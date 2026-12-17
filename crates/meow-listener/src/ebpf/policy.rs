//! Policy compilation: turns listener config into the immutable snapshot
//! the BPF data planes consume (control struct + LPM/hash map entries),
//! and mirrors the kernel decision order (spec §2.3) in userspace so the
//! order is unit-testable without a kernel. The BPF programs implement
//! the same order; this module is the reference the tests pin.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::abi::*;

/// One CIDR as (address, prefix length).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Self> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (prefix <= max).then_some(Self { addr, prefix })
    }

    pub fn parse(s: &str) -> Option<Self> {
        let (a, p) = s.split_once('/')?;
        Self::new(a.parse().ok()?, p.parse().ok()?)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = mask32(self.prefix);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = mask128(self.prefix);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }

    /// LPM trie key bytes: prefixlen (host order u32) + address bytes.
    pub fn lpm_key(&self) -> Vec<u8> {
        let mut k = Vec::with_capacity(4 + 16);
        k.extend_from_slice(&(self.prefix as u32).to_ne_bytes());
        match self.addr {
            IpAddr::V4(v4) => k.extend_from_slice(&v4.octets()),
            IpAddr::V6(v6) => k.extend_from_slice(&v6.octets()),
        }
        k
    }
}

pub fn mask32(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

pub fn mask128(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

/// Private ranges bypassed when `bypass-private-address` is on (spec §1.2).
pub const PRIVATE_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
];

pub fn is_private(ip: IpAddr) -> bool {
    PRIVATE_CIDRS
        .iter()
        .filter_map(|s| Cidr::parse(s))
        .any(|c| c.contains(ip))
}

/// Reserved / never-intercept destinations (safety gateway, spec §2.3.2):
/// unspecified, loopback is handled via host set, multicast, broadcast,
/// documentation/benchmark ranges are NOT included (they may be proxied).
pub fn is_reserved(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() || v4.octets()[0] == 0
        }
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_multicast(),
    }
}

/// Token prefix candidates (spec §2.4), first non-overlapping wins.
pub const TOKEN_V4_CANDIDATES: &[&str] = &["127.128.0.0/9", "127.64.0.0/10"];
pub const TOKEN_V6_CANDIDATES: &[&str] = &["fd53:696e:672d:626f::/64", "fd53:696e:672d:6270::/64"];

pub fn pick_token_prefix(candidates: &[&str], avoid: &[Cidr]) -> Option<Cidr> {
    candidates
        .iter()
        .filter_map(|s| Cidr::parse(s))
        .find(|cand| {
            !avoid
                .iter()
                .any(|a| a.contains(cand.addr) || cand.contains(a.addr))
        })
}

/// UID range -> minimal LPM prefix decomposition over the 32-bit UID
/// space (key = prefixlen + uid). Ranges are inclusive.
pub fn uid_range_to_lpm(start: u32, end: u32) -> Vec<(u32, u32)> {
    // (prefixlen, uid base)
    let mut out = Vec::new();
    let mut cur = start as u64;
    let end = end as u64;
    while cur <= end {
        let max_size = if cur == 0 {
            1u64 << 32
        } else {
            cur & cur.wrapping_neg()
        };
        let remaining = end - cur + 1;
        let mut size = max_size;
        while size > remaining {
            size >>= 1;
        }
        let prefixlen = 32 - size.trailing_zeros();
        out.push((prefixlen, cur as u32));
        cur += size;
    }
    out
}

/// Compiled per-role policy snapshot.
#[derive(Clone, Debug, Default)]
pub struct RolePolicy {
    pub control: Control,
    pub bypass_v4: Vec<Cidr>,
    pub bypass_v6: Vec<Cidr>,
    pub force_v4: Vec<Cidr>,
    pub force_v6: Vec<Cidr>,
    pub host_v4: Vec<Cidr>,
    pub host_v6: Vec<Cidr>,
    pub include_src_v4: Vec<Cidr>,
    pub include_src_v6: Vec<Cidr>,
    pub exclude_src_v4: Vec<Cidr>,
    pub exclude_src_v6: Vec<Cidr>,
    pub include_mac: Vec<[u8; 6]>,
    pub exclude_mac: Vec<[u8; 6]>,
    /// (prefixlen, uid, action)
    pub uid_lpm: Vec<(u32, u32, u8)>,
    /// (proto, port)
    pub bypass_ports: Vec<(u8, u16)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Intercept,
    Bypass,
    DnsHijack,
}

/// Inputs for one decision evaluation (userspace mirror).
#[derive(Clone, Copy, Debug)]
pub struct FlowQuery {
    pub proto: u8, // 6 tcp, 17 udp
    pub dst: IpAddr,
    pub dst_port: u16,
    pub src: Option<IpAddr>,
    pub src_mac: Option<[u8; 6]>,
    pub uid: Option<u32>,
    pub own_socket: bool,
    pub fragmented: bool,
}

/// Evaluate the spec §2.3 decision order against a compiled policy.
/// `role` selects UID (local) vs source MAC/CIDR (shared) semantics at
/// step 5. This mirrors the BPF programs; keep the two in sync.
pub fn decide(policy: &RolePolicy, shared_role: bool, q: &FlowQuery) -> Decision {
    let flags = policy.control.flags;
    // 1. own socket
    if q.own_socket {
        return Decision::Bypass;
    }
    // protocol / family gates, before any forced intercept
    let fam_flag = if q.dst.is_ipv4() {
        FLAG_IPV4
    } else {
        FLAG_IPV6
    };
    let proto_flag = if q.proto == 6 { FLAG_TCP } else { FLAG_UDP };
    if flags & fam_flag == 0 || flags & proto_flag == 0 {
        return Decision::Bypass;
    }
    // 2. safety gateway
    if q.fragmented || is_reserved(q.dst) || q.dst_port == 67 || q.dst_port == 68 {
        return Decision::Bypass;
    }
    // host addresses beat fake-ip
    if flags & FLAG_HOST != 0 && contains_any(&policy.host_v4, &policy.host_v6, q.dst) {
        return Decision::Bypass;
    }
    // 3. force-intercept segments + fake-ip
    if flags & FLAG_FORCE != 0 && contains_any(&policy.force_v4, &policy.force_v6, q.dst) {
        return Decision::Intercept;
    }
    if flags & FLAG_FAKEIP != 0 && in_fakeip(&policy.control, q.dst) {
        return Decision::Intercept;
    }
    let is_dns = q.dst_port == 53;
    // 4. DNS hijack mode: before source/UID policy and bypass CIDR
    if is_dns && policy.control.dns_mode == DNS_HIJACK {
        return Decision::DnsHijack;
    }
    // 5. UID / source policy
    if shared_role {
        if let Some(mac) = q.src_mac {
            if policy.exclude_mac.contains(&mac) {
                return Decision::Bypass;
            }
        }
        if let Some(src) = q.src {
            if contains_any(&policy.exclude_src_v4, &policy.exclude_src_v6, src) {
                return Decision::Bypass;
            }
        }
        let has_include = !policy.include_mac.is_empty()
            || !policy.include_src_v4.is_empty()
            || !policy.include_src_v6.is_empty();
        if has_include {
            let mac_hit = q
                .src_mac
                .map(|m| policy.include_mac.contains(&m))
                .unwrap_or(false);
            let src_hit = q
                .src
                .map(|s| contains_any(&policy.include_src_v4, &policy.include_src_v6, s))
                .unwrap_or(false);
            if !mac_hit && !src_hit {
                return Decision::Bypass;
            }
        }
    } else if flags & FLAG_UID_POLICY != 0 {
        match q.uid.and_then(|uid| uid_action(policy, uid)) {
            Some(ACTION_BYPASS) => return Decision::Bypass,
            Some(_) => {}
            None => {
                if flags & FLAG_UID_DEFAULT_BYPASS != 0 {
                    return Decision::Bypass;
                }
            }
        }
    }
    // DNS respect-policy: hijack after step 5
    if is_dns && policy.control.dns_mode == DNS_RESPECT {
        return Decision::DnsHijack;
    }
    // 6. bypass ports
    if policy
        .bypass_ports
        .iter()
        .any(|(p, port)| *p == q.proto && *port == q.dst_port)
    {
        return Decision::Bypass;
    }
    // 8. private
    if flags & FLAG_BYPASS_PRIVATE != 0 && is_private(q.dst) {
        return Decision::Bypass;
    }
    // 9. bypass CIDR (rule sets)
    if flags & FLAG_BYPASS_CIDR != 0 && contains_any(&policy.bypass_v4, &policy.bypass_v6, q.dst) {
        return Decision::Bypass;
    }
    Decision::Intercept
}

fn contains_any(v4: &[Cidr], v6: &[Cidr], ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(_) => v4.iter().any(|c| c.contains(ip)),
        IpAddr::V6(_) => v6.iter().any(|c| c.contains(ip)),
    }
}

fn uid_action(policy: &RolePolicy, uid: u32) -> Option<u8> {
    // Longest-prefix match, as the LPM trie does.
    policy
        .uid_lpm
        .iter()
        .filter(|(plen, base, _)| {
            let mask = mask32(*plen as u8);
            uid & mask == base & mask
        })
        .max_by_key(|(plen, _, _)| *plen)
        .map(|(_, _, action)| *action)
}

pub fn in_fakeip(control: &Control, ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let net = Ipv4Addr::from(control.fakeip_v4_prefix);
            let mask = u32::from(Ipv4Addr::from(control.fakeip_v4_mask));
            mask != 0 && u32::from(net) & mask == u32::from(v4) & mask
        }
        IpAddr::V6(v6) => {
            let net = Ipv6Addr::from(control.fakeip_v6_prefix);
            let mask = u128::from(Ipv6Addr::from(control.fakeip_v6_mask));
            mask != 0 && u128::from(net) & mask == u128::from(v6) & mask
        }
    }
}

/// Fill fake-ip prefix/mask fields of a control snapshot from resolver
/// ranges. Returns true when at least one family is configured.
pub fn set_fakeip(control: &mut Control, v4: Option<Cidr>, v6: Option<Cidr>) -> bool {
    let mut any = false;
    if let Some(c) = v4 {
        if let IpAddr::V4(net) = c.addr {
            control.fakeip_v4_prefix = net.octets();
            control.fakeip_v4_mask = Ipv4Addr::from(mask32(c.prefix)).octets();
            any = true;
        }
    }
    if let Some(c) = v6 {
        if let IpAddr::V6(net) = c.addr {
            control.fakeip_v6_prefix = net.octets();
            control.fakeip_v6_mask = Ipv6Addr::from(mask128(c.prefix)).octets();
            any = true;
        }
    }
    if any {
        control.flags |= FLAG_FAKEIP;
    }
    any
}

/// Token address check used by userspace reply paths.
pub fn in_token_range(control: &Control, ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let net = u32::from(Ipv4Addr::from(control.token_v4_prefix));
            let mask = u32::from(Ipv4Addr::from(control.token_v4_mask));
            mask != 0 && u32::from(v4) & mask == net & mask
        }
        IpAddr::V6(v6) => {
            let net = u128::from(Ipv6Addr::from(control.token_v6_prefix));
            u128::from(v6) >> 64 == net >> 64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_policy() -> RolePolicy {
        let mut p = RolePolicy::default();
        p.control.flags = FLAG_IPV4 | FLAG_IPV6 | FLAG_TCP | FLAG_UDP | FLAG_BYPASS_PRIVATE;
        p.control.dns_mode = DNS_HIJACK;
        p
    }

    fn q(dst: &str, port: u16) -> FlowQuery {
        FlowQuery {
            proto: 17,
            dst: dst.parse().unwrap(),
            dst_port: port,
            src: Some("192.168.6.50".parse().unwrap()),
            src_mac: None,
            uid: None,
            own_socket: false,
            fragmented: false,
        }
    }

    #[test]
    fn decision_order_dns_beats_bypass_cidr() {
        let mut p = base_policy();
        p.control.flags |= FLAG_BYPASS_CIDR;
        p.bypass_v4 = vec![Cidr::parse("223.5.5.0/24").unwrap()];
        // CN resolver in bypass set: DNS still hijacked, other ports bypass
        assert_eq!(decide(&p, true, &q("223.5.5.5", 53)), Decision::DnsHijack);
        assert_eq!(decide(&p, true, &q("223.5.5.5", 443)), Decision::Bypass);
        assert_eq!(decide(&p, true, &q("8.8.8.8", 443)), Decision::Intercept);
    }

    #[test]
    fn decision_order_private_and_safety() {
        let p = base_policy();
        assert_eq!(decide(&p, true, &q("192.168.6.1", 443)), Decision::Bypass);
        assert_eq!(decide(&p, true, &q("224.0.0.251", 5353)), Decision::Bypass);
        let mut frag = q("8.8.8.8", 443);
        frag.fragmented = true;
        assert_eq!(decide(&p, true, &frag), Decision::Bypass);
        let mut own = q("8.8.8.8", 443);
        own.own_socket = true;
        assert_eq!(decide(&p, false, &own), Decision::Bypass);
    }

    #[test]
    fn decision_order_fakeip_beats_uid_bypass() {
        let mut p = base_policy();
        set_fakeip(&mut p.control, Cidr::parse("198.18.0.0/15"), None);
        p.control.flags |= FLAG_UID_POLICY | FLAG_UID_DEFAULT_BYPASS;
        let mut query = q("198.18.1.2", 443);
        query.uid = Some(10123);
        assert_eq!(decide(&p, false, &query), Decision::Intercept);
        // non-fakeip with default-bypass UID policy bypasses
        query.dst = "8.8.8.8".parse().unwrap();
        assert_eq!(decide(&p, false, &query), Decision::Bypass);
    }

    #[test]
    fn decision_order_shared_source_policy() {
        let mut p = base_policy();
        p.include_mac = vec![[0xaa, 0xbb, 0xcc, 0, 0, 1]];
        p.exclude_src_v4 = vec![Cidr::parse("192.168.6.50/32").unwrap()];
        // excluded source never intercepted, even DNS in respect mode
        p.control.dns_mode = DNS_RESPECT;
        assert_eq!(decide(&p, true, &q("8.8.8.8", 53)), Decision::Bypass);
        // include-mac hit intercepts
        let mut query = q("8.8.8.8", 443);
        query.src = Some("192.168.6.60".parse().unwrap());
        query.src_mac = Some([0xaa, 0xbb, 0xcc, 0, 0, 1]);
        assert_eq!(decide(&p, true, &query), Decision::Intercept);
        // no include hit bypasses
        query.src_mac = Some([0xaa, 0xbb, 0xcc, 0, 0, 2]);
        assert_eq!(decide(&p, true, &query), Decision::Bypass);
    }

    #[test]
    fn uid_range_lpm_decomposition() {
        assert_eq!(uid_range_to_lpm(1000, 1000), vec![(32, 1000)]);
        assert_eq!(uid_range_to_lpm(0, u32::MAX), vec![(0, 0)]);
        let parts = uid_range_to_lpm(10000, 19999); // android user 0 app range-ish
        let covered: u64 = parts.iter().map(|(p, _)| 1u64 << (32 - p)).sum();
        assert_eq!(covered, 10000);
        for (plen, base) in &parts {
            assert!(base & !mask32(*plen as u8) == 0 || *plen == 0);
        }
    }

    #[test]
    fn token_prefix_avoids_overlap() {
        let avoid = vec![Cidr::parse("127.128.0.0/9").unwrap()];
        let picked = pick_token_prefix(TOKEN_V4_CANDIDATES, &avoid).unwrap();
        assert_eq!(picked, Cidr::parse("127.64.0.0/10").unwrap());
        let picked = pick_token_prefix(TOKEN_V4_CANDIDATES, &[]).unwrap();
        assert_eq!(picked, Cidr::parse("127.128.0.0/9").unwrap());
    }

    #[test]
    fn cidr_contains_and_lpm_key() {
        let c = Cidr::parse("223.5.5.0/24").unwrap();
        assert!(c.contains("223.5.5.5".parse().unwrap()));
        assert!(!c.contains("223.5.6.5".parse().unwrap()));
        let k = c.lpm_key();
        assert_eq!(k.len(), 8);
        assert_eq!(u32::from_ne_bytes(k[..4].try_into().unwrap()), 24);
        assert_eq!(&k[4..], &[223, 5, 5, 0]);
    }
}
