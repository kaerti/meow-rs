//! Typed configuration for the eBPF inbound (`listeners: - type: ebpf`).
//!
//! This is the *normalized* form produced by meow-config's
//! `build_ebpf_listener_spec` from the YAML schema (design spec
//! `02-ebpf-spec.md` §1): role selection is already resolved into
//! [`EbpfMode`] (the role blocks are always present; a disabled
//! role's block is default-valued), legacy spellings
//! (`dns-mode`/`bypass-private-address` at the top level, `ipv6-mode`,
//! `shared.advanced.*`, `tcp-splice`) are already folded into the fields
//! below, and every value has passed range/format validation. The
//! listener implementation consumes this struct as-is; it must not
//! re-interpret YAML spellings.
//!
//! The struct lives in meow-common (not meow-config) so the listener
//! crate can name it without depending on the config parser — the same
//! reason `ConnType::Ebpf` lives here. It is plain data: `Eq` so
//! `ListenerSpec` can keep deriving `Eq`, and serde with kebab-case
//! names matching the YAML schema for API/diagnostic round-trips.

use serde::{Deserialize, Serialize};

fn is_false(value: &bool) -> bool {
    !*value
}

/// Default `udp-timeout` (seconds) — spec §1.1.
pub const EBPF_DEFAULT_UDP_TIMEOUT_SECS: u64 = 300;
/// Minimum accepted `udp-timeout` (seconds) — spec §1.1.
pub const EBPF_MIN_UDP_TIMEOUT_SECS: u64 = 5;
/// Default kernel state-map capacity when `state-capacity` is unset or
/// `0` — spec §1.2/§1.3.
pub const EBPF_DEFAULT_STATE_CAPACITY: u32 = 65_536;
/// Per-role, per-address-family cap on normalized `bypass-exclude`
/// entries (the LPM trie capacity) — spec §1.2.
pub const EBPF_BYPASS_EXCLUDE_MAX_NORMALIZED: usize = 4096;
/// Per-list cap on shared `include-source-cidr`/`exclude-source-cidr`
/// entries (LPM capacity, spec §2.2).
pub const EBPF_SOURCE_CIDR_MAX: usize = 4096;
/// Per-list cap on shared `include-mac-address`/`exclude-mac-address`
/// entries (hash capacity, spec §2.2).
pub const EBPF_MAC_ADDRESS_MAX: usize = 1024;

/// Which interception roles an eBPF listener runs — spec §1.1 `mode`.
/// The `local.enable`/`shared.enable` spelling is resolved into this
/// enum at config-build time; it never reaches the listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EbpfMode {
    /// Intercept this host's own process sockets only.
    #[default]
    Local,
    /// Intercept downstream-interface forwarded traffic only.
    Shared,
    /// Both roles, with independent policies.
    Hybrid,
}

impl EbpfMode {
    /// Whether the local role runs in this mode.
    pub fn local_enabled(self) -> bool {
        matches!(self, Self::Local | Self::Hybrid)
    }

    /// Whether the shared role runs in this mode.
    pub fn shared_enabled(self) -> bool {
        matches!(self, Self::Shared | Self::Hybrid)
    }
}

/// Per-role DNS (port 53) handling — spec §1.2/§1.3 `dns-mode`,
/// decision order in §2.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum EbpfDnsMode {
    /// Hijack DNS before UID/source policy and bypass CIDRs.
    #[default]
    #[serde(rename = "hijack")]
    Hijack,
    /// Apply the role policy first; hijack only what policy intercepts.
    /// YAML spells this `respect_policy` (alias `respect_bypass`).
    #[serde(
        rename = "respect_policy",
        alias = "respect-policy",
        alias = "respect_bypass",
        alias = "respect-bypass"
    )]
    RespectPolicy,
    /// Never hijack; port 53 is ordinary traffic.
    #[serde(rename = "off")]
    Off,
}

/// Local-role data plane — spec §1.2 `local.data-plane`.
///
/// `Tc` is modeled so the config layer can reject it with an explicit
/// "not implemented" error this phase instead of silently falling back
/// to `Cgroup`; a successfully built config therefore never carries it
/// until the TC data plane lands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LocalDataPlane {
    /// cgroup sockaddr hooks rewriting the destination to a token
    /// address.
    #[default]
    Cgroup,
    /// Default-interface egress TC + veth + `sk_assign` (not yet
    /// implemented; config build hard-errors).
    Tc,
}

/// Shared-role data plane — spec §1.3 `shared.data-plane`.
///
/// `SocketAssign` is modeled for the same explicit-rejection reason as
/// [`LocalDataPlane::Tc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum SharedDataPlane {
    /// TC ingress destination rewrite to a token address, egress
    /// source restore. Needs Ethernet framing.
    #[default]
    #[serde(rename = "packet_rewrite", alias = "packet-rewrite")]
    PacketRewrite,
    /// Five-tuple-preserving `sk_assign` + policy routing (not yet
    /// implemented; config build hard-errors).
    #[serde(rename = "socket_assign", alias = "socket-assign")]
    SocketAssign,
}

/// `fakeip-icmp` — spec §1.1/§3.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FakeipIcmp {
    /// Do not touch ICMP.
    #[default]
    Off,
    /// Synthesize ICMP Echo Replies for fake-IP destinations in the
    /// kernel. Config build enforces the TC-attach-point precondition
    /// it can decide statically (a shared role, or local-TC once that
    /// exists); the "a fake-IP range is configured" precondition needs
    /// the DNS section and is the runtime's to enforce before attach.
    Reply,
}

/// Normalized `local:` role policy — spec §1.2. Meaningful only when
/// [`EbpfListenerConfig::mode`] enables the local role; a disabled
/// role carries the default block and must be ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct EbpfLocalConfig {
    pub data_plane: LocalDataPlane,
    /// cgroup v2 directory to attach to; `None` = auto-detect. When
    /// set it is an absolute path (config-checked); that it lies inside
    /// a cgroup2 mount is a runtime check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup_path: Option<String>,
    pub dns_mode: EbpfDnsMode,
    /// Intercept IPv6 flows (legacy `ipv6-mode` already folded in).
    pub ipv6: bool,
    /// Let private-range destinations bypass interception.
    pub bypass_private_address: bool,
    /// Rule-provider names whose ipcidr entries bypass, local role
    /// only (stacked on the top-level list).
    pub bypass_rule_set: Vec<String>,
    /// Destination CIDRs forced to intercept, ahead of configurable
    /// bypass. Normalized CIDR strings: host bits truncated,
    /// IPv4-mapped IPv6 prefixes of /96 or longer folded to IPv4,
    /// exact duplicates removed; at most
    /// [`EBPF_BYPASS_EXCLUDE_MAX_NORMALIZED`] entries per address
    /// family. Every entry re-parses as a CIDR.
    pub bypass_exclude: Vec<String>,
    pub include_uid: Vec<u32>,
    pub exclude_uid: Vec<u32>,
    /// Inclusive `(start, end)` UID ranges, `start <= end`.
    pub include_uid_range: Vec<(u32, u32)>,
    pub exclude_uid_range: Vec<(u32, u32)>,
    /// Android only: user IDs whose UID ranges are included. Config
    /// build rejects a non-empty list on non-Android targets.
    pub include_android_user: Vec<u32>,
    /// Android only: package names resolved to UIDs at runtime.
    pub include_package: Vec<String>,
    pub exclude_package: Vec<String>,
    /// Destination ports never intercepted.
    pub bypass_port: Vec<u16>,
    /// Inclusive `(start, end)` port ranges, `start <= end`.
    pub bypass_port_range: Vec<(u16, u16)>,
    /// Kernel state-map capacity (legacy `state-capacity`, `0`/unset
    /// already resolved to [`EBPF_DEFAULT_STATE_CAPACITY`]).
    pub state_capacity: u32,
}

impl Default for EbpfLocalConfig {
    fn default() -> Self {
        Self {
            data_plane: LocalDataPlane::default(),
            cgroup_path: None,
            dns_mode: EbpfDnsMode::default(),
            ipv6: true,
            bypass_private_address: true,
            bypass_rule_set: Vec::new(),
            bypass_exclude: Vec::new(),
            include_uid: Vec::new(),
            exclude_uid: Vec::new(),
            include_uid_range: Vec::new(),
            exclude_uid_range: Vec::new(),
            include_android_user: Vec::new(),
            include_package: Vec::new(),
            exclude_package: Vec::new(),
            bypass_port: Vec::new(),
            bypass_port_range: Vec::new(),
            state_capacity: EBPF_DEFAULT_STATE_CAPACITY,
        }
    }
}

/// Normalized `shared:` role policy — spec §1.3. Meaningful only
/// when [`EbpfListenerConfig::mode`] enables the shared role; a
/// disabled role carries the default block (empty `interface`) and
/// must be ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct EbpfSharedConfig {
    pub data_plane: SharedDataPlane,
    pub dns_mode: EbpfDnsMode,
    /// Downstream interfaces to attach to. When the shared role is
    /// enabled: guaranteed non-empty, no empty names, no `lo`, no
    /// duplicates.
    pub interface: Vec<String>,
    /// Single-arm gateway: keep attaching even when an interface is
    /// also the default upstream.
    pub allow_default_upstream: bool,
    pub ipv6: bool,
    pub bypass_private_address: bool,
    pub bypass_rule_set: Vec<String>,
    /// Same normalization contract as
    /// [`EbpfLocalConfig::bypass_exclude`].
    pub bypass_exclude: Vec<String>,
    /// Source-address policy (spec §1.3): any exclude hit (MAC or
    /// CIDR) never intercepts; if any include list is non-empty, a MAC
    /// or CIDR include hit is required to intercept. Normalized like
    /// `bypass_exclude`; at most [`EBPF_SOURCE_CIDR_MAX`] per list.
    pub include_source_cidr: Vec<String>,
    pub exclude_source_cidr: Vec<String>,
    /// Source MAC policy, parsed to bytes. At most
    /// [`EBPF_MAC_ADDRESS_MAX`] per list.
    pub include_mac_address: Vec<[u8; 6]>,
    pub exclude_mac_address: Vec<[u8; 6]>,
    pub bypass_port: Vec<u16>,
    /// Inclusive `(start, end)` port ranges, `start <= end`.
    pub bypass_port_range: Vec<(u16, u16)>,
    pub state_capacity: u32,
}

impl Default for EbpfSharedConfig {
    fn default() -> Self {
        Self {
            data_plane: SharedDataPlane::default(),
            dns_mode: EbpfDnsMode::default(),
            interface: Vec::new(),
            allow_default_upstream: false,
            ipv6: true,
            bypass_private_address: true,
            bypass_rule_set: Vec::new(),
            bypass_exclude: Vec::new(),
            include_source_cidr: Vec::new(),
            exclude_source_cidr: Vec::new(),
            include_mac_address: Vec::new(),
            exclude_mac_address: Vec::new(),
            bypass_port: Vec::new(),
            bypass_port_range: Vec::new(),
            state_capacity: EBPF_DEFAULT_STATE_CAPACITY,
        }
    }
}

/// One normalized `type: ebpf` listener — spec §1.1 top-level fields
/// plus the enabled roles' policy blocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct EbpfListenerConfig {
    pub mode: EbpfMode,
    /// Intercept TCP flows (`network: [tcp, udp]`; at least one of
    /// the two is always true).
    pub network_tcp: bool,
    /// Intercept UDP flows.
    pub network_udp: bool,
    /// UDP session idle timeout in seconds (`udp-timeout`, at least
    /// [`EBPF_MIN_UDP_TIMEOUT_SECS`]).
    #[serde(rename = "udp-timeout")]
    pub udp_timeout: u64,
    /// TC program priority (smaller runs first); `None` = the
    /// runtime's default allocation. Legacy
    /// `shared.advanced.tc-priority` is folded in here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tc_priority: Option<u16>,
    /// Rule-provider names whose ipcidr entries bypass for every
    /// enabled role (role lists stack on top).
    pub bypass_rule_set: Vec<String>,
    /// With a coexisting TUN, bypass destinations arriving at the TUN
    /// go direct (spec §3.4).
    pub bypass_tun_direct: bool,
    pub fakeip_icmp: FakeipIcmp,
    /// Local role policy; meaningful iff `mode.local_enabled()`
    /// (default-valued and to be ignored otherwise).
    pub local: EbpfLocalConfig,
    /// Shared role policy; meaningful iff `mode.shared_enabled()`.
    pub shared: EbpfSharedConfig,
    /// The legacy top-level `tcp-splice` key was present: accepted,
    /// ignored, and warned about once at config build (spec §1.1).
    /// Carried so reload diffs/diagnostics can see the key was there.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tcp_splice_ignored: bool,
    /// Legacy `shared.advanced.routing-mark`/`routing-table` was
    /// present: accepted, ignored (marks/tables are auto-allocated),
    /// and warned about once at config build (spec §1.3).
    #[serde(default, skip_serializing_if = "is_false")]
    pub legacy_advanced_ignored: bool,
}

impl Default for EbpfListenerConfig {
    fn default() -> Self {
        Self {
            mode: EbpfMode::default(),
            network_tcp: true,
            network_udp: true,
            udp_timeout: EBPF_DEFAULT_UDP_TIMEOUT_SECS,
            tc_priority: None,
            bypass_rule_set: Vec::new(),
            bypass_tun_direct: true,
            fakeip_icmp: FakeipIcmp::default(),
            local: EbpfLocalConfig::default(),
            shared: EbpfSharedConfig::default(),
            tcp_splice_ignored: false,
            legacy_advanced_ignored: false,
        }
    }
}
