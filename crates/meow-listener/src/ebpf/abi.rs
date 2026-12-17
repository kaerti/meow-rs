//! Kernel/userspace ABI shared with the C BPF programs in
//! `crates/meow-listener/ebpf-bpf/abi.h`. Layouts here must match abi.h
//! byte-for-byte; the const assertions below pin the sizes the BPF side
//! was written against. Clean-room design from
//! `design/02-ebpf-spec.md` §2.2 semantics (own layout).

pub const FLAG_IPV4: u32 = 1;
pub const FLAG_IPV6: u32 = 2;
pub const FLAG_TCP: u32 = 4;
pub const FLAG_UDP: u32 = 8;
pub const FLAG_BYPASS_PRIVATE: u32 = 16;
pub const FLAG_INCLUDE_SRC: u32 = 32;
pub const FLAG_EXCLUDE_SRC: u32 = 64;
pub const FLAG_INCLUDE_MAC: u32 = 128;
pub const FLAG_EXCLUDE_MAC: u32 = 256;
pub const FLAG_BYPASS_PORT: u32 = 512;
pub const FLAG_FAKEIP: u32 = 1024;
pub const FLAG_HOST: u32 = 2048;
pub const FLAG_BYPASS_CIDR: u32 = 4096;
pub const FLAG_FORCE: u32 = 8192;
pub const FLAG_UID_POLICY: u32 = 16384;
pub const FLAG_UID_DEFAULT_BYPASS: u32 = 32768;

pub const DNS_HIJACK: u16 = 0;
pub const DNS_RESPECT: u16 = 1;
pub const DNS_OFF: u16 = 2;

pub const ACTION_INTERCEPT: u8 = 1;
pub const ACTION_BYPASS: u8 = 2;
pub const SELF_BYPASS_BIT: u32 = 1;

/// Stats indices (PERCPU_ARRAY of 8 u64) in both data planes.
pub mod stats {
    pub const INTERCEPT: usize = 0;
    pub const BYPASS: usize = 1;
    pub const TOKEN_FAIL: usize = 2;
    pub const REWRITE_FAIL: usize = 3;
    pub const EGRESS_RESTORE: usize = 4;
    pub const EGRESS_MISS: usize = 5;
    pub const DNS_HIJACK: usize = 6;
    pub const FAKEIP: usize = 7;
    pub const COUNT: usize = 8;
}

/// Control snapshot written to `*_control` ARRAY(1) maps. Address fields
/// hold network-order bytes; the u32 fields are stored so their in-memory
/// bytes equal the IPv4 octets.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Control {
    pub enabled: u32,
    pub flags: u32,
    pub listener_port: u16,
    pub dns_mode: u16,
    pub udp_timeout: u32,
    pub token_v4_prefix: [u8; 4],
    pub token_v4_mask: [u8; 4],
    pub token_v6_prefix: [u8; 16],
    pub fakeip_v4_prefix: [u8; 4],
    pub fakeip_v4_mask: [u8; 4],
    pub fakeip_v6_prefix: [u8; 16],
    pub fakeip_v6_mask: [u8; 16],
    pub generation: u32,
    pub reserved: [u32; 3],
}

/// shared: flow lookup by original 5-tuple (44B).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FlowOrigKey {
    pub ifindex: u32,
    pub family: u8,
    pub proto: u8,
    pub client_port: u16, // network order raw
    pub orig_port: u16,   // network order raw
    pub pad: u16,
    pub client_addr: [u8; 16],
    pub orig_addr: [u8; 16],
}

/// shared: flow value carrying the assigned token (40B).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TokenValue {
    pub token_addr: [u8; 16],
    pub generation: u64,
    pub last_seen_ns: u64,
    pub src_mac: [u8; 6],
    pub pad: u16,
}

/// shared: reverse lookup keyed by what the internal listener sees (40B).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ListenerKey {
    pub family: u8,
    pub proto: u8,
    pub listener_port: u16, // network order raw
    pub client_port: u16,   // network order raw
    pub pad: u16,
    pub token_addr: [u8; 16],
    pub client_addr: [u8; 16],
}

/// shared: original destination recovered from a token (40B).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OrigValue {
    pub family: u8,
    pub proto: u8,
    pub port: u16, // network order raw
    pub ifindex: u32,
    pub addr: [u8; 16],
    pub generation: u64,
    pub src_mac: [u8; 6],
    pub pad: u16,
}

/// cgroup: redirect lookup keyed by token (24B).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CgroupListenerKey {
    pub family: u8,
    pub proto: u8,
    pub listener_port: u16, // network order raw
    pub pad: u32,
    pub token_addr: [u8; 16],
}

/// cgroup: original destination (40B). flags bit0 = connected UDP.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CgroupOrigValue {
    pub family: u8,
    pub proto: u8,
    pub port: u16, // network order raw
    pub flags: u32,
    pub addr: [u8; 16],
    pub cookie: u64,
    pub created_ns: u64,
}

const _: () = assert!(core::mem::size_of::<Control>() == 96);
const _: () = assert!(core::mem::size_of::<FlowOrigKey>() == 44);
const _: () = assert!(core::mem::size_of::<TokenValue>() == 40);
const _: () = assert!(core::mem::size_of::<ListenerKey>() == 40);
const _: () = assert!(core::mem::size_of::<OrigValue>() == 40);
const _: () = assert!(core::mem::size_of::<CgroupListenerKey>() == 24);
const _: () = assert!(core::mem::size_of::<CgroupOrigValue>() == 40);

/// View a repr(C) ABI struct as bytes for map update/lookup.
pub fn as_bytes<T>(v: &T) -> &[u8] {
    // SAFETY: T is one of the repr(C) plain-data ABI structs above; the
    // slice borrows v and does not outlive it.
    unsafe { core::slice::from_raw_parts((v as *const T).cast::<u8>(), core::mem::size_of::<T>()) }
}

/// Reinterpret map value bytes as an ABI struct (copy out).
pub fn from_bytes<T: Copy>(bytes: &[u8]) -> Option<T> {
    if bytes.len() < core::mem::size_of::<T>() {
        return None;
    }
    // SAFETY: length checked; T is plain data, read_unaligned tolerates
    // any alignment of the byte buffer.
    Some(unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}

pub fn addr16(ip: std::net::IpAddr) -> [u8; 16] {
    let mut out = [0u8; 16];
    match ip {
        std::net::IpAddr::V4(v4) => out[..4].copy_from_slice(&v4.octets()),
        std::net::IpAddr::V6(v6) => out.copy_from_slice(&v6.octets()),
    }
    out
}

pub fn ip_from16(family: u8, addr: &[u8; 16]) -> Option<std::net::IpAddr> {
    match family {
        4 => Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            addr[0], addr[1], addr[2], addr[3],
        ))),
        6 => Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(*addr))),
        _ => None,
    }
}
