//! Linux/Android runtime for the eBPF inbound. See mod.rs for scope.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use meow_common::ConnType;
use meow_common::ebpf_config::{
    EbpfDnsMode, EbpfListenerConfig, EbpfMode, FakeipIcmp, LocalDataPlane, SharedDataPlane,
};
use meow_common::ebpf_diag::{
    EbpfDiagHandle, EbpfInboundDiagnostics, EbpfMaintenance, EbpfMapResource,
};
use meow_common::metadata::Metadata;
use meow_common::network::Network;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Semaphore, mpsc};
use tracing::{info, warn};

use super::abi::*;
use super::loader::{self, BpfLink, BpfObject};
use super::policy::{self, Cidr, RolePolicy};

const SHARED_OBJ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ebpf/shared.o"));
const CGROUP_OBJ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ebpf/cgroup.o"));
const FAKEIP_ICMP_OBJ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ebpf/fakeip_icmp.o"));

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct RoleState {
    policy: RolePolicy,
    object: BpfObject,
    control_map: String,
    stats_map: String,
}

pub struct Prepared {
    state: Arc<State>,
    tcp4: Option<TcpListener>,
    tcp6: Option<TcpListener>,
    udp4: Option<Arc<UdpSocket>>,
    udp6: Option<Arc<UdpSocket>>,
}

struct State {
    tunnel: meow_tunnel::Tunnel,
    name: String,
    cfg: EbpfListenerConfig,
    listener_port: u16,
    local: Option<RoleState>,
    shared: Option<RoleState>,
    fakeip_icmp: Option<BpfObject>,
    // Links drop = detach. Order in Vec is attach order; Drop of State
    // releases in reverse via explicit teardown in Drop impl below.
    links: std::sync::Mutex<Vec<BpfLink>>,
    sysctl_leases: Vec<SysctlLease>,
    token_routes: Vec<Cidr>,
    diag: Arc<EbpfDiagHandle>,
    diag_id: u64,
    dns_udp_sem: Arc<Semaphore>,
    dns_tcp_sem: Arc<Semaphore>,
    udp_flows: tokio::sync::Mutex<HashMap<UdpFlowKey, mpsc::Sender<Vec<u8>>>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct UdpFlowKey {
    client: SocketAddr,
    orig_dst: SocketAddr,
    token: IpAddr,
}

struct SysctlLease {
    path: String,
    original: String,
    set_value: String,
}

impl Drop for State {
    fn drop(&mut self) {
        // Detach order (R1): flip control off first so in-flight packets
        // stop being rewritten, then drop links (detach), then restore
        // sysctls and token routes, then unregister diagnostics.
        for role in [&self.local, &self.shared].into_iter().flatten() {
            if let Ok(map) = role.object.map(&role.control_map) {
                let mut control = role.policy.control;
                control.enabled = 0;
                let _ = map.update(&0u32.to_ne_bytes(), as_bytes(&control));
            }
        }
        if let Ok(mut links) = self.links.lock() {
            links.clear(); // dropping link fds detaches, reverse order below
        }
        for lease in &self.sysctl_leases {
            if std::fs::read_to_string(&lease.path)
                .map(|v| v.trim() == lease.set_value)
                .unwrap_or(false)
            {
                let _ = std::fs::write(&lease.path, &lease.original);
            }
        }
        for route in &self.token_routes {
            let _ = netlink_local_route(*route, false);
        }
        meow_common::ebpf_diag::unregister(self.diag_id);
    }
}

impl Prepared {
    pub fn diag_id(&self) -> u64 {
        self.state.diag_id
    }

    pub async fn run(self) {
        let Prepared {
            state,
            tcp4,
            tcp6,
            udp4,
            udp6,
        } = self;
        let mut tasks = Vec::new();
        for listener in [tcp4, tcp6].into_iter().flatten() {
            let st = Arc::clone(&state);
            tasks.push(tokio::spawn(async move {
                loop {
                    match listener.accept().await {
                        Ok((stream, peer)) => {
                            let st = Arc::clone(&st);
                            tokio::spawn(handle_tcp(st, stream, peer));
                        }
                        Err(e) => {
                            warn!(listener = %st.name, "ebpf tcp accept: {e}");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
            }));
        }
        for sock in [udp4, udp6].into_iter().flatten() {
            let st = Arc::clone(&state);
            tasks.push(tokio::spawn(async move {
                udp_loop(st, sock).await;
            }));
        }
        {
            let st = Arc::clone(&state);
            tasks.push(tokio::spawn(async move {
                maintenance_loop(st).await;
            }));
        }
        // Run until all tasks end (they don't, unless aborted by the
        // app's shutdown dropping this future).
        for t in tasks {
            let _ = t.await;
        }
    }
}

pub fn prepare(
    tunnel: meow_tunnel::Tunnel,
    name: String,
    cfg: EbpfListenerConfig,
) -> anyhow::Result<Prepared> {
    let local_enabled = matches!(cfg.mode, EbpfMode::Local | EbpfMode::Hybrid);
    let shared_enabled = matches!(cfg.mode, EbpfMode::Shared | EbpfMode::Hybrid);
    if local_enabled && cfg.local.data_plane != LocalDataPlane::Cgroup {
        anyhow::bail!(
            "ebpf listener {name}: local data-plane tc is not implemented yet (phase 3); use cgroup"
        );
    }
    if shared_enabled && cfg.shared.data_plane != SharedDataPlane::PacketRewrite {
        anyhow::bail!(
            "ebpf listener {name}: shared data-plane socket_assign is not implemented yet (phase 3); use packet_rewrite"
        );
    }
    if !cfg.local.include_package.is_empty() || !cfg.local.exclude_package.is_empty() {
        anyhow::bail!(
            "ebpf listener {name}: include-package/exclude-package UID resolution is not implemented yet; use include-uid ranges"
        );
    }
    if !cfg.bypass_rule_set.is_empty()
        || !cfg.local.bypass_rule_set.is_empty()
        || !cfg.shared.bypass_rule_set.is_empty()
    {
        // Rule-provider CIDR feed is not wired yet; failing loudly beats
        // silently intercepting traffic the config said to bypass.
        anyhow::bail!(
            "ebpf listener {name}: bypass-rule-set is not wired to rule providers yet; \
             remove it or use bypass-exclude/private bypass for now"
        );
    }

    // Internal listeners first (transaction: bind before attach).
    let (tcp4, tcp6, udp4, udp6, listener_port) = bind_internal(&cfg)?;

    let resolver = tunnel.inner().resolver();
    let fake_v4 = resolver.fake_ip_v4_net().and_then(|n| match n {
        ipnet::IpNet::V4(v4) => Cidr::new(IpAddr::V4(v4.network()), v4.prefix_len()),
        _ => None,
    });
    let fake_v6 = resolver.fake_ip_v6_net().and_then(|n| match n {
        ipnet::IpNet::V6(v6) => Cidr::new(IpAddr::V6(v6.network()), v6.prefix_len()),
        _ => None,
    });
    if cfg.fakeip_icmp == FakeipIcmp::Reply && fake_v4.is_none() && fake_v6.is_none() {
        anyhow::bail!(
            "ebpf listener {name}: fakeip-icmp reply requires a configured fake-ip range"
        );
    }

    let host_addrs = local_addresses();
    let mut avoid: Vec<Cidr> = host_addrs
        .iter()
        .map(|ip| Cidr {
            addr: *ip,
            prefix: if ip.is_ipv4() { 32 } else { 128 },
        })
        .collect();
    if let Some(f) = fake_v4 {
        avoid.push(f);
    }
    if let Some(f) = fake_v6 {
        avoid.push(f);
    }
    let token_v4 = policy::pick_token_prefix(policy::TOKEN_V4_CANDIDATES, &avoid)
        .ok_or_else(|| anyhow::anyhow!("ebpf listener {name}: no free IPv4 token prefix"))?;
    let token_v6 = policy::pick_token_prefix(policy::TOKEN_V6_CANDIDATES, &avoid)
        .ok_or_else(|| anyhow::anyhow!("ebpf listener {name}: no free IPv6 token prefix"))?;

    let diag_id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    let diag = EbpfDiagHandle::new(EbpfInboundDiagnostics {
        id: diag_id,
        name: name.clone(),
        mode: format!("{:?}", cfg.mode).to_lowercase(),
        local_data_plane: local_enabled.then(|| "cgroup".to_string()),
        shared_data_plane: shared_enabled.then(|| "packet_rewrite".to_string()),
        self_bypass: "tgid+cookie".to_string(),
        ..Default::default()
    });

    let mut state = State {
        tunnel,
        name: name.clone(),
        cfg: cfg.clone(),
        listener_port,
        local: None,
        shared: None,
        fakeip_icmp: None,
        links: std::sync::Mutex::new(Vec::new()),
        sysctl_leases: Vec::new(),
        token_routes: Vec::new(),
        diag: Arc::clone(&diag),
        diag_id,
        dns_udp_sem: Arc::new(Semaphore::new(256)),
        dns_tcp_sem: Arc::new(Semaphore::new(128)),
        udp_flows: tokio::sync::Mutex::new(HashMap::new()),
    };

    // Build + populate + attach each role; on error, State drop rolls
    // back whatever was attached so far.
    let result = (|| -> anyhow::Result<()> {
        if shared_enabled {
            let role = build_shared_role(
                &cfg,
                listener_port,
                token_v4,
                token_v6,
                fake_v4,
                fake_v6,
                &host_addrs,
            )?;
            state.shared = Some(role);
            attach_shared(&mut state)?;
        }
        if local_enabled {
            let role = build_local_role(
                &cfg,
                listener_port,
                token_v4,
                token_v6,
                fake_v4,
                fake_v6,
                &host_addrs,
            )?;
            state.local = Some(role);
            attach_local(&mut state)?;
        }
        if cfg.fakeip_icmp == FakeipIcmp::Reply {
            attach_fakeip_icmp(&mut state, fake_v4, fake_v6)?;
        }
        // Token v6 local route so rewritten packets enter the stack.
        if cfg.shared.ipv6 || cfg.local.ipv6 {
            match netlink_local_route(token_v6, true) {
                Ok(()) => state.token_routes.push(token_v6),
                Err(e) => {
                    warn!(listener = %name, "ebpf token v6 local route: {e} (IPv6 intercept may not deliver)")
                }
            }
        }
        // Flip policies on last.
        for role in [&state.local, &state.shared].into_iter().flatten() {
            let map = role.object.map(&role.control_map)?;
            let mut control = role.policy.control;
            control.enabled = 1;
            map.update(&0u32.to_ne_bytes(), as_bytes(&control))?;
        }
        Ok(())
    })();
    if let Err(e) = result {
        drop(state); // rollback: detach + restore
        return Err(e);
    }

    meow_common::ebpf_diag::register(diag);
    info!(
        listener = %name,
        port = listener_port,
        mode = ?cfg.mode,
        "ebpf inbound attached (token v4 {token_v4:?} v6 {token_v6:?})"
    );
    Ok(Prepared {
        state: Arc::new(state),
        tcp4,
        tcp6,
        udp4,
        udp6,
    })
}

fn bind_internal(
    cfg: &EbpfListenerConfig,
) -> anyhow::Result<(
    Option<TcpListener>,
    Option<TcpListener>,
    Option<Arc<UdpSocket>>,
    Option<Arc<UdpSocket>>,
    u16,
)> {
    let want_tcp = cfg.network_tcp;
    let want_udp = cfg.network_udp;
    for _ in 0..16 {
        let tcp4 = if want_tcp {
            Some(std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))?)
        } else {
            None
        };
        let port = match &tcp4 {
            Some(l) => l.local_addr()?.port(),
            None => {
                // Probe a free port via UDP bind.
                let probe = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
                probe.local_addr()?.port()
            }
        };
        let tcp6 = if want_tcp {
            match bind_tcp6(port) {
                Ok(l) => Some(l),
                Err(_) => continue,
            }
        } else {
            None
        };
        let udp4 = if want_udp {
            match bind_udp(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))) {
                Ok(s) => Some(Arc::new(s)),
                Err(_) => continue,
            }
        } else {
            None
        };
        let udp6 = if want_udp {
            match bind_udp(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))) {
                Ok(s) => Some(Arc::new(s)),
                Err(_) => continue,
            }
        } else {
            None
        };
        let tcp4 = tcp4
            .map(|l| {
                l.set_nonblocking(true)?;
                TcpListener::from_std(l)
            })
            .transpose()?;
        let tcp6 = tcp6
            .map(|l| {
                l.set_nonblocking(true)?;
                TcpListener::from_std(l)
            })
            .transpose()?;
        return Ok((tcp4, tcp6, udp4, udp6, port));
    }
    anyhow::bail!("ebpf: could not bind internal listeners on a common port")
}

fn bind_tcp6(port: u16) -> io::Result<std::net::TcpListener> {
    let sock = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    sock.set_only_v6(true)?;
    sock.set_reuse_address(true)?;
    sock.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into())?;
    sock.listen(1024)?;
    Ok(sock.into())
}

fn bind_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if addr.is_ipv6() {
        sock.set_only_v6(true)?;
    }
    sock.set_reuse_address(true)?;
    set_pktinfo(sock.as_raw_fd(), addr.is_ipv4())?;
    sock.bind(&addr.into())?;
    sock.set_nonblocking(true)?;
    UdpSocket::from_std(sock.into())
}

fn set_pktinfo(fd: RawFd, v4: bool) -> io::Result<()> {
    let one: i32 = 1;
    // SAFETY: setsockopt with i32 value.
    let ret = unsafe {
        if v4 {
            libc::setsockopt(
                fd,
                libc::SOL_IP,
                8, // IP_PKTINFO
                (&one as *const i32).cast(),
                4,
            )
        } else {
            libc::setsockopt(
                fd,
                41, // SOL_IPV6
                50, // IPV6_PKTINFO
                (&one as *const i32).cast(),
                4,
            )
        }
    };
    if ret != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn local_addresses() -> Vec<IpAddr> {
    let mut out = Vec::new();
    // SAFETY: getifaddrs/freeifaddrs pair, list walked while alive.
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() {
                match (*ifa.ifa_addr).sa_family as i32 {
                    libc::AF_INET => {
                        let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        out.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                            sin.sin_addr.s_addr,
                        ))));
                    }
                    libc::AF_INET6 => {
                        let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                        out.push(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)));
                    }
                    _ => {}
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}

fn base_control(
    cfg: &EbpfListenerConfig,
    port: u16,
    token_v4: Cidr,
    token_v6: Cidr,
    fake_v4: Option<Cidr>,
    fake_v6: Option<Cidr>,
    ipv6: bool,
    dns_mode: EbpfDnsMode,
    bypass_private: bool,
) -> Control {
    let mut flags = FLAG_IPV4 | FLAG_HOST;
    if ipv6 {
        flags |= FLAG_IPV6;
    }
    if cfg.network_tcp {
        flags |= FLAG_TCP;
    }
    if cfg.network_udp {
        flags |= FLAG_UDP;
    }
    if bypass_private {
        flags |= FLAG_BYPASS_PRIVATE;
    }
    let mut control = Control {
        enabled: 0,
        flags,
        // BPF side reads control.listener_port as host order (abi.h).
        listener_port: port,
        dns_mode: match dns_mode {
            EbpfDnsMode::Hijack => DNS_HIJACK,
            EbpfDnsMode::RespectPolicy => DNS_RESPECT,
            EbpfDnsMode::Off => DNS_OFF,
        },
        udp_timeout: cfg.udp_timeout as u32,
        generation: 1,
        ..Default::default()
    };
    if let IpAddr::V4(net) = token_v4.addr {
        control.token_v4_prefix = net.octets();
        control.token_v4_mask = Ipv4Addr::from(policy::mask32(token_v4.prefix)).octets();
    }
    if let IpAddr::V6(net) = token_v6.addr {
        control.token_v6_prefix = net.octets();
    }
    policy::set_fakeip(&mut control, fake_v4, fake_v6);
    control
}

fn split_cidrs(list: &[String]) -> (Vec<Cidr>, Vec<Cidr>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for s in list {
        if let Some(c) = Cidr::parse(s) {
            if c.addr.is_ipv4() {
                v4.push(c);
            } else {
                v6.push(c);
            }
        }
    }
    (v4, v6)
}

fn host_cidrs(addrs: &[IpAddr]) -> (Vec<Cidr>, Vec<Cidr>) {
    let mut v4 = vec![Cidr::parse("127.0.0.0/8").unwrap()];
    let mut v6 = vec![Cidr::parse("::1/128").unwrap()];
    for ip in addrs {
        let c = Cidr {
            addr: *ip,
            prefix: if ip.is_ipv4() { 32 } else { 128 },
        };
        if ip.is_ipv4() {
            v4.push(c);
        } else {
            v6.push(c);
        }
    }
    (v4, v6)
}

fn bypass_ports(ports: &[u16], ranges: &[(u16, u16)]) -> Vec<(u8, u16)> {
    let mut out = Vec::new();
    for p in ports {
        out.push((6, *p));
        out.push((17, *p));
    }
    for (start, end) in ranges {
        for p in *start..=*end {
            out.push((6, p));
            out.push((17, p));
        }
    }
    out
}

fn populate_lpm(map: &loader::BpfMap, cidrs: &[Cidr]) -> anyhow::Result<()> {
    for c in cidrs {
        map.update(&c.lpm_key(), &[ACTION_BYPASS])?;
    }
    Ok(())
}

fn populate_common_maps(
    object: &BpfObject,
    prefix: &str,
    policy: &RolePolicy,
) -> anyhow::Result<()> {
    populate_lpm(
        object.map(&format!("{prefix}_bypass_ipv4"))?,
        &policy.bypass_v4,
    )?;
    populate_lpm(
        object.map(&format!("{prefix}_bypass_ipv6"))?,
        &policy.bypass_v6,
    )?;
    populate_lpm(
        object.map(&format!("{prefix}_force_ipv4"))?,
        &policy.force_v4,
    )?;
    populate_lpm(
        object.map(&format!("{prefix}_force_ipv6"))?,
        &policy.force_v6,
    )?;
    populate_lpm(object.map(&format!("{prefix}_host4"))?, &policy.host_v4)?;
    populate_lpm(object.map(&format!("{prefix}_host6"))?, &policy.host_v6)?;
    let port_map = object.map(&format!("{prefix}_bypass_port"))?;
    for (proto, port) in &policy.bypass_ports {
        let key = ((*proto as u32) << 16) | *port as u32;
        port_map.update(&key.to_ne_bytes(), &[ACTION_BYPASS])?;
    }
    Ok(())
}

fn build_shared_role(
    cfg: &EbpfListenerConfig,
    port: u16,
    token_v4: Cidr,
    token_v6: Cidr,
    fake_v4: Option<Cidr>,
    fake_v6: Option<Cidr>,
    host_addrs: &[IpAddr],
) -> anyhow::Result<RoleState> {
    let sh = &cfg.shared;
    let mut policy = RolePolicy {
        control: base_control(
            cfg,
            port,
            token_v4,
            token_v6,
            fake_v4,
            fake_v6,
            sh.ipv6,
            sh.dns_mode,
            sh.bypass_private_address,
        ),
        ..Default::default()
    };
    let (fv4, fv6) = split_cidrs(&sh.bypass_exclude);
    policy.force_v4 = fv4;
    policy.force_v6 = fv6;
    if !policy.force_v4.is_empty() || !policy.force_v6.is_empty() {
        policy.control.flags |= FLAG_FORCE;
    }
    let (hv4, hv6) = host_cidrs(host_addrs);
    policy.host_v4 = hv4;
    policy.host_v6 = hv6;
    let (iv4, iv6) = split_cidrs(&sh.include_source_cidr);
    policy.include_src_v4 = iv4;
    policy.include_src_v6 = iv6;
    let (ev4, ev6) = split_cidrs(&sh.exclude_source_cidr);
    policy.exclude_src_v4 = ev4;
    policy.exclude_src_v6 = ev6;
    policy.include_mac = sh.include_mac_address.clone();
    policy.exclude_mac = sh.exclude_mac_address.clone();
    if !policy.include_src_v4.is_empty()
        || !policy.include_src_v6.is_empty()
        || !policy.include_mac.is_empty()
    {
        policy.control.flags |= FLAG_INCLUDE_SRC;
    }
    if !policy.exclude_src_v4.is_empty()
        || !policy.exclude_src_v6.is_empty()
        || !policy.exclude_mac.is_empty()
    {
        policy.control.flags |= FLAG_EXCLUDE_SRC;
    }
    if !policy.include_mac.is_empty() {
        policy.control.flags |= FLAG_INCLUDE_MAC;
    }
    if !policy.exclude_mac.is_empty() {
        policy.control.flags |= FLAG_EXCLUDE_MAC;
    }
    policy.bypass_ports = bypass_ports(&sh.bypass_port, &sh.bypass_port_range);
    if !policy.bypass_ports.is_empty() {
        policy.control.flags |= FLAG_BYPASS_PORT;
    }

    let mut overrides = HashMap::new();
    if sh.state_capacity > 0 {
        for m in ["shared_flow_by_original", "shared_flow_by_token"] {
            overrides.insert(m.to_string(), sh.state_capacity);
        }
    }
    let object = loader::load_object(SHARED_OBJ, &overrides)
        .map_err(|e| anyhow::anyhow!("ebpf shared object: {e}"))?;
    populate_common_maps(&object, "shared", &policy)?;
    populate_lpm(object.map("shared_include_src4")?, &policy.include_src_v4)?;
    populate_lpm(object.map("shared_include_src6")?, &policy.include_src_v6)?;
    populate_lpm(object.map("shared_exclude_src4")?, &policy.exclude_src_v4)?;
    populate_lpm(object.map("shared_exclude_src6")?, &policy.exclude_src_v6)?;
    for mac in &policy.include_mac {
        object
            .map("shared_include_mac")?
            .update(mac, &[ACTION_INTERCEPT])?;
    }
    for mac in &policy.exclude_mac {
        object
            .map("shared_exclude_mac")?
            .update(mac, &[ACTION_BYPASS])?;
    }
    object
        .map("shared_control")?
        .update(&0u32.to_ne_bytes(), as_bytes(&policy.control))?;
    Ok(RoleState {
        policy,
        object,
        control_map: "shared_control".into(),
        stats_map: "shared_stats".into(),
    })
}

fn build_local_role(
    cfg: &EbpfListenerConfig,
    port: u16,
    token_v4: Cidr,
    token_v6: Cidr,
    fake_v4: Option<Cidr>,
    fake_v6: Option<Cidr>,
    host_addrs: &[IpAddr],
) -> anyhow::Result<RoleState> {
    let lo = &cfg.local;
    let mut policy = RolePolicy {
        control: base_control(
            cfg,
            port,
            token_v4,
            token_v6,
            fake_v4,
            fake_v6,
            lo.ipv6,
            lo.dns_mode,
            lo.bypass_private_address,
        ),
        ..Default::default()
    };
    policy.control.reserved[0] = std::process::id();
    let (fv4, fv6) = split_cidrs(&lo.bypass_exclude);
    policy.force_v4 = fv4;
    policy.force_v6 = fv6;
    if !policy.force_v4.is_empty() || !policy.force_v6.is_empty() {
        policy.control.flags |= FLAG_FORCE;
    }
    let (hv4, hv6) = host_cidrs(host_addrs);
    policy.host_v4 = hv4;
    policy.host_v6 = hv6;
    // UID policy: include ranges intercept, exclude ranges bypass
    // (longest-prefix wins in-kernel). Default: intercept unless an
    // include list exists, then default bypass.
    let mut uid_lpm: Vec<(u32, u32, u8)> = Vec::new();
    for uid in &lo.include_uid {
        uid_lpm.push((32, *uid, ACTION_INTERCEPT));
    }
    for (start, end) in &lo.include_uid_range {
        for (plen, base) in policy::uid_range_to_lpm(*start, *end) {
            uid_lpm.push((plen, base, ACTION_INTERCEPT));
        }
    }
    for uid in &lo.exclude_uid {
        uid_lpm.push((32, *uid, ACTION_BYPASS));
    }
    for (start, end) in &lo.exclude_uid_range {
        for (plen, base) in policy::uid_range_to_lpm(*start, *end) {
            uid_lpm.push((plen, base, ACTION_BYPASS));
        }
    }
    // Android per-user app UID ranges: user * 100000 + [10000, 19999].
    for user in &lo.include_android_user {
        let base = user.saturating_mul(100_000);
        for (plen, b) in policy::uid_range_to_lpm(base + 10_000, base + 19_999) {
            uid_lpm.push((plen, b, ACTION_INTERCEPT));
        }
    }
    let has_include = !lo.include_uid.is_empty()
        || !lo.include_uid_range.is_empty()
        || !lo.include_android_user.is_empty();
    if !uid_lpm.is_empty() {
        policy.control.flags |= FLAG_UID_POLICY;
        if has_include {
            policy.control.flags |= FLAG_UID_DEFAULT_BYPASS;
        }
    }
    policy.uid_lpm = uid_lpm;
    policy.bypass_ports = bypass_ports(&lo.bypass_port, &lo.bypass_port_range);
    if !policy.bypass_ports.is_empty() {
        policy.control.flags |= FLAG_BYPASS_PORT;
    }

    let mut overrides = HashMap::new();
    if lo.state_capacity > 0 {
        for m in ["cgroup_tcp_redirect", "cgroup_udp_redirect"] {
            overrides.insert(m.to_string(), lo.state_capacity);
        }
    }
    let object = loader::load_object(CGROUP_OBJ, &overrides)
        .map_err(|e| anyhow::anyhow!("ebpf cgroup object: {e}"))?;
    populate_common_maps(&object, "cgroup", &policy)?;
    let uid_map = object.map("cgroup_uid_policy")?;
    for (plen, base, action) in &policy.uid_lpm {
        let mut key = Vec::with_capacity(8);
        key.extend_from_slice(&plen.to_ne_bytes());
        key.extend_from_slice(&base.to_ne_bytes());
        uid_map.update(&key, &[*action])?;
    }
    object
        .map("cgroup_control")?
        .update(&0u32.to_ne_bytes(), as_bytes(&policy.control))?;
    Ok(RoleState {
        policy,
        object,
        control_map: "cgroup_control".into(),
        stats_map: "cgroup_stats".into(),
    })
}

fn ifindex(name: &str) -> anyhow::Result<u32> {
    let cname = std::ffi::CString::new(name)?;
    // SAFETY: if_nametoindex with NUL-terminated name.
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        anyhow::bail!("ebpf: interface {name} not found")
    }
    Ok(idx)
}

fn default_upstream_iface() -> Option<String> {
    let route = std::fs::read_to_string("/proc/net/route").ok()?;
    for line in route.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() > 2 && fields[1] == "00000000" {
            return Some(fields[0].to_string());
        }
    }
    None
}

fn sysctl_lease(state: &mut State, path: String, value: &str) {
    let Ok(original) = std::fs::read_to_string(&path) else {
        return;
    };
    let original = original.trim().to_string();
    if original == value {
        return;
    }
    if std::fs::write(&path, value).is_ok() {
        state.sysctl_leases.push(SysctlLease {
            path,
            original,
            set_value: value.to_string(),
        });
    }
}

fn attach_shared(state: &mut State) -> anyhow::Result<()> {
    let upstream = default_upstream_iface();
    // Sysctl leases first (mutable state), before borrowing the role.
    for iface in state.cfg.shared.interface.clone() {
        if !state.cfg.shared.allow_default_upstream && upstream.as_deref() == Some(iface.as_str()) {
            continue;
        }
        sysctl_lease(
            state,
            format!("/proc/sys/net/ipv4/conf/{iface}/route_localnet"),
            "1",
        );
        sysctl_lease(
            state,
            format!("/proc/sys/net/ipv4/conf/{iface}/arp_announce"),
            "2",
        );
    }
    let role = state.shared.as_ref().unwrap();
    let ingress = role.object.prog("ingress")?;
    let egress = role.object.prog("egress")?;
    let mut attached = 0;
    for iface in &state.cfg.shared.interface {
        if !state.cfg.shared.allow_default_upstream && upstream.as_deref() == Some(iface.as_str()) {
            warn!(listener = %state.name, iface, "ebpf shared: interface is default upstream, skipping attach (set allow-default-upstream for single-arm)");
            continue;
        }
        let idx = ifindex(iface)?;
        let link_in = loader::attach_tcx(ingress, idx, true, format!("shared ingress {iface}"))?;
        let link_out = loader::attach_tcx(egress, idx, false, format!("shared egress {iface}"))?;
        state.links.lock().unwrap().push(link_in);
        state.links.lock().unwrap().push(link_out);
        attached += 1;
    }
    if attached == 0 {
        anyhow::bail!(
            "ebpf listener {}: shared mode attached to no interface",
            state.name
        );
    }
    Ok(())
}

fn cgroup2_mount() -> anyhow::Result<String> {
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")?;
    for line in mountinfo.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() > 8 && parts[parts.len() - 3] == "cgroup2" {
            return Ok(parts[4].to_string());
        }
    }
    anyhow::bail!("ebpf: cgroup2 mount not found (cgroup v1 is not supported)")
}

fn attach_local(state: &mut State) -> anyhow::Result<()> {
    let path = match &state.cfg.local.cgroup_path {
        Some(p) if !p.is_empty() => p.clone(),
        _ => cgroup2_mount()?,
    };
    let dir = std::fs::File::open(&path)
        .map_err(|e| anyhow::anyhow!("ebpf: open cgroup path {path}: {e}"))?;
    let role = state.local.as_ref().unwrap();
    let programs: [(&str, u32); 7] = [
        ("connect4", loader::ATTACH_CGROUP_INET4_CONNECT),
        ("connect6", loader::ATTACH_CGROUP_INET6_CONNECT),
        ("sendmsg4", loader::ATTACH_CGROUP_UDP4_SENDMSG),
        ("sendmsg6", loader::ATTACH_CGROUP_UDP6_SENDMSG),
        ("recvmsg4", loader::ATTACH_CGROUP_UDP4_RECVMSG),
        ("recvmsg6", loader::ATTACH_CGROUP_UDP6_RECVMSG),
        ("sock_release", loader::ATTACH_CGROUP_INET_SOCK_RELEASE),
    ];
    for (name, attach_type) in programs {
        let prog = role.object.prog(name)?;
        let link = loader::attach_cgroup(
            prog,
            dir.as_raw_fd(),
            attach_type,
            format!("local {name} {path}"),
        )
        .map_err(|e| {
            anyhow::anyhow!(
                "{e} (on Android 15+ this may be netd's exclusive attach; netd takeover is phase 4)"
            )
        })?;
        state.links.lock().unwrap().push(link);
    }
    Ok(())
}

fn attach_fakeip_icmp(
    state: &mut State,
    fake_v4: Option<Cidr>,
    fake_v6: Option<Cidr>,
) -> anyhow::Result<()> {
    let object = loader::load_object(FAKEIP_ICMP_OBJ, &HashMap::new())
        .map_err(|e| anyhow::anyhow!("ebpf fakeip_icmp object: {e}"))?;
    let mut control = Control {
        enabled: 1,
        flags: FLAG_IPV4 | FLAG_IPV6,
        generation: 1,
        ..Default::default()
    };
    policy::set_fakeip(&mut control, fake_v4, fake_v6);
    object
        .map("fakeip_icmp_control")?
        .update(&0u32.to_ne_bytes(), as_bytes(&control))?;
    let prog = object.prog("fakeip_icmp_reply")?;
    let mut attached = 0;
    for iface in &state.cfg.shared.interface {
        let idx = ifindex(iface)?;
        let link = loader::attach_tcx(prog, idx, true, format!("fakeip-icmp {iface}"))?;
        state.links.lock().unwrap().push(link);
        attached += 1;
    }
    if attached == 0 {
        anyhow::bail!(
            "ebpf listener {}: fakeip-icmp reply needs a shared interface to attach to",
            state.name
        );
    }
    state.fakeip_icmp = Some(object);
    Ok(())
}

/// Add/remove a local route for the token prefix via rtnetlink.
fn netlink_local_route(cidr: Cidr, add: bool) -> io::Result<()> {
    // SAFETY: raw netlink socket + message built in a fixed buffer.
    unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, 0 /* NETLINK_ROUTE */);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let mut buf = [0u8; 256];
        // nlmsghdr
        let family: u8 = if cidr.addr.is_ipv4() { 2 } else { 10 };
        let addr_len = if cidr.addr.is_ipv4() { 4 } else { 16 };
        // rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, flags
        let rtmsg_off = 16;
        buf[rtmsg_off] = family;
        buf[rtmsg_off + 1] = cidr.prefix;
        buf[rtmsg_off + 4] = 255; // RT_TABLE_LOCAL
        buf[rtmsg_off + 5] = 4; // RTPROT_STATIC
        buf[rtmsg_off + 6] = 254; // RT_SCOPE_HOST
        buf[rtmsg_off + 7] = 2; // RTN_LOCAL
        let mut off = rtmsg_off + 12;
        // RTA_DST = 1
        let attr_len = 4 + addr_len;
        buf[off..off + 2].copy_from_slice(&(attr_len as u16).to_ne_bytes());
        buf[off + 2..off + 4].copy_from_slice(&1u16.to_ne_bytes());
        match cidr.addr {
            IpAddr::V4(v4) => buf[off + 4..off + 8].copy_from_slice(&v4.octets()),
            IpAddr::V6(v6) => buf[off + 4..off + 20].copy_from_slice(&v6.octets()),
        }
        off += (attr_len + 3) & !3;
        // RTA_OIF = 4, lo ifindex 1
        buf[off..off + 2].copy_from_slice(&8u16.to_ne_bytes());
        buf[off + 2..off + 4].copy_from_slice(&4u16.to_ne_bytes());
        buf[off + 4..off + 8].copy_from_slice(&1u32.to_ne_bytes());
        off += 8;
        let msg_type: u16 = if add { 24 } else { 25 }; // RTM_NEWROUTE/DELROUTE
        buf[0..4].copy_from_slice(&(off as u32).to_ne_bytes());
        buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        let flags: u16 = 0x1 | 0x4 | if add { 0x400 | 0x100 } else { 0 }; // REQUEST|ACK|CREATE|EXCL
        buf[6..8].copy_from_slice(&flags.to_ne_bytes());
        buf[8..12].copy_from_slice(&1u32.to_ne_bytes()); // seq
        let sent = libc::send(fd.as_raw_fd(), buf.as_ptr().cast(), off, 0);
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut resp = [0u8; 256];
        let n = libc::recv(fd.as_raw_fd(), resp.as_mut_ptr().cast(), resp.len(), 0);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        // NLMSG_ERROR = 2, error code at offset 16
        if n >= 20 && u16::from_ne_bytes(resp[4..6].try_into().unwrap()) == 2 {
            let err = i32::from_ne_bytes(resp[16..20].try_into().unwrap());
            if err != 0 && err != -17 {
                // -EEXIST tolerated on add
                return Err(io::Error::from_raw_os_error(-err));
            }
        }
        Ok(())
    }
}

// ---- data path ----

struct OrigDst {
    dst: SocketAddr,
    src_mac: Option<[u8; 6]>,
    dns_hijack: bool,
}

fn lookup_orig(state: &State, proto: u8, client: SocketAddr, token: SocketAddr) -> Option<OrigDst> {
    let family: u8 = if token.is_ipv4() { 4 } else { 6 };
    // Shared role first (key includes client), then local cgroup.
    if let Some(role) = &state.shared {
        let key = ListenerKey {
            family,
            proto,
            listener_port: state.listener_port.to_be(),
            client_port: client.port().to_be(),
            pad: 0,
            token_addr: addr16(token.ip()),
            client_addr: addr16(client.ip()),
        };
        if let Ok(map) = role.object.map("shared_flow_by_token") {
            if let Ok(raw) = map.lookup(as_bytes(&key), std::mem::size_of::<OrigValue>()) {
                if let Some(v) = from_bytes::<OrigValue>(&raw) {
                    if let Some(ip) = ip_from16(v.family, &v.addr) {
                        let dst = SocketAddr::new(ip, u16::from_be(v.port));
                        return Some(OrigDst {
                            dst,
                            src_mac: Some(v.src_mac),
                            dns_hijack: dst.port() == 53 && role.policy.control.dns_mode != DNS_OFF,
                        });
                    }
                }
            }
        }
    }
    if let Some(role) = &state.local {
        let key = CgroupListenerKey {
            family,
            proto,
            listener_port: state.listener_port.to_be(),
            pad: 0,
            token_addr: addr16(token.ip()),
        };
        let map_name = if proto == 6 {
            "cgroup_tcp_redirect"
        } else {
            "cgroup_udp_redirect"
        };
        if let Ok(map) = role.object.map(map_name) {
            if let Ok(raw) = map.lookup(as_bytes(&key), std::mem::size_of::<CgroupOrigValue>()) {
                if let Some(v) = from_bytes::<CgroupOrigValue>(&raw) {
                    if let Some(ip) = ip_from16(v.family, &v.addr) {
                        let dst = SocketAddr::new(ip, u16::from_be(v.port));
                        return Some(OrigDst {
                            dst,
                            src_mac: None,
                            dns_hijack: dst.port() == 53 && role.policy.control.dns_mode != DNS_OFF,
                        });
                    }
                }
            }
        }
    }
    None
}

async fn handle_tcp(state: Arc<State>, stream: tokio::net::TcpStream, peer: SocketAddr) {
    let Ok(local) = stream.local_addr() else {
        return;
    };
    let Some(orig) = lookup_orig(&state, 6, peer, local) else {
        warn!(listener = %state.name, %peer, %local, "ebpf tcp: no token mapping, dropping");
        return;
    };
    if orig.dns_hijack {
        handle_dns_tcp(state, stream).await;
        return;
    }
    let metadata = Metadata {
        network: Network::Tcp,
        conn_type: ConnType::Ebpf,
        src_ip: Some(peer.ip()),
        src_port: peer.port(),
        dst_ip: Some(orig.dst.ip()),
        dst_port: orig.dst.port(),
        in_name: state.name.clone().into(),
        in_port: state.listener_port,
        ..Default::default()
    };
    let inner = state.tunnel.inner();
    meow_tunnel::tcp::handle_tcp_socket(&inner, stream, metadata).await;
}

async fn handle_dns_tcp(state: Arc<State>, mut stream: tokio::net::TcpStream) {
    let Ok(_permit) = state.dns_tcp_sem.clone().try_acquire_owned() else {
        return; // over budget: close (spec §3.2)
    };
    let resolver = state.tunnel.inner().resolver();
    loop {
        let mut len_buf = [0u8; 2];
        if stream.read_exact(&mut len_buf).await.is_err() {
            return;
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 || len > 65535 {
            return;
        }
        let mut query = vec![0u8; len];
        if stream.read_exact(&mut query).await.is_err() {
            return;
        }
        match meow_dns::DnsServer::handle_query(&query, &resolver).await {
            Ok(resp) => {
                let mut out = Vec::with_capacity(2 + resp.len());
                out.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                out.extend_from_slice(&resp);
                if stream.write_all(&out).await.is_err() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

async fn udp_loop(state: Arc<State>, sock: Arc<UdpSocket>) {
    let mut buf = vec![0u8; 65536];
    loop {
        // Wait readable, then raw recvmsg to learn the token dst.
        if sock.readable().await.is_err() {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        }
        loop {
            match recvmsg_pktinfo(sock.as_raw_fd(), &mut buf) {
                Ok((n, client, token_ip)) => {
                    let token = SocketAddr::new(token_ip, state.listener_port);
                    let payload = buf[..n].to_vec();
                    handle_udp_packet(Arc::clone(&state), client, token, payload).await;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    warn!(listener = %state.name, "ebpf udp recvmsg: {e}");
                    break;
                }
            }
        }
    }
}

async fn handle_udp_packet(
    state: Arc<State>,
    client: SocketAddr,
    token: SocketAddr,
    payload: Vec<u8>,
) {
    let Some(orig) = lookup_orig(&state, 17, client, token) else {
        return;
    };
    if orig.dns_hijack {
        let Ok(_permit) = state.dns_udp_sem.clone().try_acquire_owned() else {
            return; // over budget: drop
        };
        let resolver = state.tunnel.inner().resolver();
        if let Ok(resp) = meow_dns::DnsServer::handle_query(&payload, &resolver).await {
            let _ = send_from_token(token.ip(), state.listener_port, client, &resp);
        }
        return;
    }
    let key = UdpFlowKey {
        client,
        orig_dst: orig.dst,
        token: token.ip(),
    };
    let sender = {
        let mut flows = state.udp_flows.lock().await;
        if let Some(tx) = flows.get(&key) {
            if tx.try_send(payload.clone()).is_ok() {
                return;
            }
        }
        let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
        flows.insert(key, tx.clone());
        tokio::spawn(udp_flow_relay(Arc::clone(&state), key, orig.dst, rx));
        tx
    };
    let _ = sender.try_send(payload);
}

async fn udp_flow_relay(
    state: Arc<State>,
    key: UdpFlowKey,
    orig_dst: SocketAddr,
    mut rx: mpsc::Receiver<Vec<u8>>,
) {
    let result = udp_flow_relay_inner(&state, key, orig_dst, &mut rx).await;
    if let Err(e) = result {
        tracing::debug!(listener = %state.name, "ebpf udp flow {} -> {} ended: {e}", key.client, orig_dst);
    }
    state.udp_flows.lock().await.remove(&key);
}

async fn udp_flow_relay_inner(
    state: &Arc<State>,
    key: UdpFlowKey,
    orig_dst: SocketAddr,
    rx: &mut mpsc::Receiver<Vec<u8>>,
) -> Result<(), String> {
    let mut metadata = Metadata {
        network: Network::Udp,
        conn_type: ConnType::Ebpf,
        src_ip: Some(key.client.ip()),
        src_port: key.client.port(),
        dst_ip: Some(orig_dst.ip()),
        dst_port: orig_dst.port(),
        in_name: state.name.clone().into(),
        in_port: state.listener_port,
        ..Default::default()
    };
    let inner = state.tunnel.inner();
    if matches!(
        inner.pre_handle_metadata(&mut metadata),
        meow_tunnel::PreHandleVerdict::Drop
    ) {
        return Err("unmapped fake-ip destination".into());
    }
    inner.pre_resolve(&mut metadata).await;
    let resolved = match inner.resolve_udp_dst(&mut metadata).await {
        Some(t) => Some(t),
        None => inner.resolve_proxy_flow(&mut metadata).await,
    };
    let Some(meow_tunnel::ResolvedTarget {
        adapter: proxy,
        rule_name,
        rule_payload,
        route: _route,
    }) = resolved
    else {
        return Err(format!(
            "no matching rule for {}",
            metadata.remote_address()
        ));
    };
    let dst_addr = if proxy.adapter_type() == meow_common::AdapterType::Dns {
        metadata.dns_udp_dst(Some(orig_dst))
    } else {
        let Some(dst_ip) = metadata.dst_ip else {
            return Err("dst_ip not resolved".into());
        };
        SocketAddr::new(dst_ip, metadata.dst_port)
    };
    let conn: Arc<dyn meow_common::ProxyPacketConn> = Arc::from(
        inner
            .dial_udp_routed(proxy.as_ref(), &metadata, &rule_name, &rule_payload)
            .await
            .map_err(|e| format!("dial_udp via {}: {e}", proxy.name()))?,
    );
    drop(_route);

    // Reply path: send from the token address so the BPF egress/recvmsg
    // hook restores the original source identity for the client.
    let token_ip = key.token;
    let listener_port = state.listener_port;
    let client = key.client;
    let (up_tx, mut up_rx) = mpsc::channel::<Vec<u8>>(64);
    let reply_task = tokio::spawn({
        let conn = Arc::clone(&conn);
        async move {
            let mut rbuf = vec![0u8; 65536];
            loop {
                match conn.read_packet(&mut rbuf).await {
                    Ok((n, _from)) => {
                        if up_tx.send(rbuf[..n].to_vec()).await.is_err() {
                            return;
                        }
                    }
                    Err(_) => return,
                }
            }
        }
    });

    let idle = Duration::from_secs(state.cfg.udp_timeout.max(5));
    let result = loop {
        tokio::select! {
            pkt = rx.recv() => {
                match pkt {
                    Some(p) => {
                        if let Err(e) = conn.write_packet(&p, &dst_addr).await {
                            break Err(format!("write_packet: {e}"));
                        }
                    }
                    None => break Ok(()),
                }
            }
            reply = up_rx.recv() => {
                match reply {
                    Some(p) => {
                        if let Err(e) = send_from_token(token_ip, listener_port, client, &p) {
                            break Err(format!("reply send: {e}"));
                        }
                    }
                    None => break Ok(()),
                }
            }
            _ = tokio::time::sleep(idle) => break Ok(()),
        }
    };
    reply_task.abort();
    result
}

/// Send a UDP reply sourced from token:listener_port. A fresh socket
/// per send keeps this simple; reply volume is DNS/flow-reply scale
/// and the socket is closed immediately (documented v1 trade-off).
fn send_from_token(
    token_ip: IpAddr,
    listener_port: u16,
    client: SocketAddr,
    payload: &[u8],
) -> io::Result<()> {
    let domain = if token_ip.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    // IP_FREEBIND / IPV6_FREEBIND: token addr is not assigned to an iface.
    let one: i32 = 1;
    // SAFETY: setsockopt with i32.
    unsafe {
        if token_ip.is_ipv4() {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_IP,
                15,
                (&one as *const i32).cast(),
                4,
            );
        } else {
            libc::setsockopt(sock.as_raw_fd(), 41, 78, (&one as *const i32).cast(), 4);
        }
    }
    sock.bind(&SocketAddr::new(token_ip, listener_port).into())?;
    sock.connect(&client.into())?;
    sock.send(payload)?;
    Ok(())
}

/// recvmsg learning payload, client source, and packet destination
/// (token) via IP_PKTINFO / IPV6_PKTINFO.
fn recvmsg_pktinfo(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, IpAddr)> {
    // SAFETY: msghdr/iovec/cmsg buffers are stack-owned and sized.
    unsafe {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut addr: libc::sockaddr_storage = std::mem::zeroed();
        let mut cbuf = [0u8; 128];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_name = (&mut addr as *mut libc::sockaddr_storage).cast();
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as u32;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = cbuf.len() as _;
        let n = libc::recvmsg(fd, &mut msg, 0);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let client = sockaddr_to_socketaddr(&addr)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad source addr"))?;
        // Walk cmsgs for pktinfo.
        let mut dst: Option<IpAddr> = None;
        let mut offset = 0usize;
        let controllen = msg.msg_controllen as usize;
        while offset + std::mem::size_of::<libc::cmsghdr>() <= controllen {
            let hdr = std::ptr::read_unaligned(cbuf.as_ptr().add(offset).cast::<libc::cmsghdr>());
            let cmsg_len = hdr.cmsg_len as usize;
            if cmsg_len < std::mem::size_of::<libc::cmsghdr>() {
                break;
            }
            let data_off = offset + std::mem::size_of::<libc::cmsghdr>();
            if hdr.cmsg_level == libc::SOL_IP && hdr.cmsg_type == 8 {
                // struct in_pktinfo { ifindex, spec_dst, addr }
                if data_off + 12 <= cbuf.len() {
                    let mut octets = [0u8; 4];
                    octets.copy_from_slice(&cbuf[data_off + 8..data_off + 12]);
                    dst = Some(IpAddr::V4(Ipv4Addr::from(octets)));
                }
            } else if hdr.cmsg_level == 41 && hdr.cmsg_type == 50 {
                // struct in6_pktinfo { addr[16], ifindex }
                if data_off + 16 <= cbuf.len() {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&cbuf[data_off..data_off + 16]);
                    dst = Some(IpAddr::V6(Ipv6Addr::from(octets)));
                }
            }
            offset += (cmsg_len + 7) & !7;
        }
        let dst = dst.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "no pktinfo cmsg on udp packet")
        })?;
        Ok((n as usize, client, dst))
    }
}

fn sockaddr_to_socketaddr(addr: &libc::sockaddr_storage) -> Option<SocketAddr> {
    // SAFETY: family checked before reinterpretation.
    unsafe {
        match addr.ss_family as i32 {
            libc::AF_INET => {
                let sin = &*(addr as *const libc::sockaddr_storage as *const libc::sockaddr_in);
                Some(SocketAddr::from((
                    Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)),
                    u16::from_be(sin.sin_port),
                )))
            }
            libc::AF_INET6 => {
                let sin6 = &*(addr as *const libc::sockaddr_storage as *const libc::sockaddr_in6);
                Some(SocketAddr::from((
                    Ipv6Addr::from(sin6.sin6_addr.s6_addr),
                    u16::from_be(sin6.sin6_port),
                )))
            }
            _ => None,
        }
    }
}

// ---- maintenance / diagnostics ----

async fn maintenance_loop(state: Arc<State>) {
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    loop {
        tick.tick().await;
        refresh_diag(&state);
        refresh_fakeip(&state);
    }
}

fn refresh_fakeip(state: &State) {
    let resolver = state.tunnel.inner().resolver();
    let fake_v4 = resolver.fake_ip_v4_net().and_then(|n| match n {
        ipnet::IpNet::V4(v4) => Cidr::new(IpAddr::V4(v4.network()), v4.prefix_len()),
        _ => None,
    });
    let fake_v6 = resolver.fake_ip_v6_net().and_then(|n| match n {
        ipnet::IpNet::V6(v6) => Cidr::new(IpAddr::V6(v6.network()), v6.prefix_len()),
        _ => None,
    });
    for role in [&state.local, &state.shared].into_iter().flatten() {
        let mut control = role.policy.control;
        control.enabled = 1;
        control.flags &= !FLAG_FAKEIP;
        control.fakeip_v4_mask = [0; 4];
        control.fakeip_v6_mask = [0; 16];
        policy::set_fakeip(&mut control, fake_v4, fake_v6);
        if let Ok(map) = role.object.map(&role.control_map) {
            let _ = map.update(&0u32.to_ne_bytes(), as_bytes(&control));
        }
    }
}

fn refresh_diag(state: &State) {
    let mut counters: Vec<(String, u64)> = Vec::new();
    let mut resources: Vec<EbpfMapResource> = Vec::new();
    let names = [
        "intercept",
        "bypass",
        "token_fail",
        "rewrite_fail",
        "egress_restore",
        "egress_miss",
        "dns_hijack",
        "fakeip",
    ];
    for (role_name, role) in [("local", &state.local), ("shared", &state.shared)] {
        let Some(role) = role else { continue };
        if let Ok(stats) = role.object.map(&role.stats_map) {
            for (i, n) in names.iter().enumerate() {
                counters.push((format!("{role_name}.{n}"), stats.percpu_u64_sum(i as u32)));
            }
        }
        for map in role.object.maps.values() {
            resources.push(EbpfMapResource {
                name: map.name.clone(),
                map_type: map.map_type,
                capacity: map.max_entries,
                entries: None,
                status: "configured".into(),
            });
        }
    }
    resources.sort_by(|a, b| a.name.cmp(&b.name));
    state.diag.update(|d| {
        d.counters = counters;
        d.resources = resources;
        if d.maintenance.is_empty() {
            d.maintenance = vec![EbpfMaintenance {
                usage_known: false,
                ..Default::default()
            }];
        }
    });
}
