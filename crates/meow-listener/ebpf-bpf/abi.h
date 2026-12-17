/*
 * meow-plus eBPF inbound: shared ABI between the BPF C programs in this
 * directory and the Rust loader/policy code.
 *
 * Clean-room implementation written from design/02-ebpf-spec.md section 2
 * and the loader ABI contract. No code or objects were copied from the
 * reference implementation.
 *
 * Conventions (loader must match these exactly):
 *  - All address fields store raw network-order bytes in memory. A u32
 *    address field therefore holds the IP bytes in memory order, whatever
 *    the host endianness (bpfel/bpfeb objects both rely on this).
 *  - Port fields inside map keys/values store the raw network-order port
 *    bytes (i.e. the two bytes as they appear in the packet / sockaddr).
 *  - control.listener_port is the exception: it is a plain host-order
 *    port number written by the loader.
 *  - IPv4 addresses inside 16-byte fields occupy the first 4 bytes, the
 *    remaining 12 bytes are zero. family is 4 or 6.
 *  - The IPv6 token prefix is a /64: the first 8 bytes of
 *    token_v6_prefix are the prefix, the last 8 bytes are host bits the
 *    BPF program fills from the flow hash. There is no v6 token mask in
 *    the ABI, so /64 is part of the contract.
 *  - cgroup_control.reserved[0] is own_tgid: the loader writes its own
 *    pid there (0 disables). cgroup connect/sendmsg programs pass any
 *    socket created by that thread group, in addition to the per-socket
 *    cookie check. shared/fakeip_icmp controls ignore reserved[0].
 *  - FLAG_INCLUDE_* / FLAG_EXCLUDE_* / FLAG_HOST / FLAG_FORCE /
 *    FLAG_BYPASS_CIDR / FLAG_BYPASS_PORT / FLAG_FAKEIP / FLAG_UID_POLICY
 *    being set means "the corresponding policy map / rule is configured
 *    (non-empty)". The programs skip the map lookup entirely when the
 *    flag is clear, so the loader may leave unused maps empty.
 */
#ifndef MEOW_EBPF_ABI_H
#define MEOW_EBPF_ABI_H

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef int s32;
typedef long s64;

#define SEC(name) __attribute__((section(name), used))
#define __always_inline __attribute__((always_inline)) static inline

/* ---- policy flags (control.flags) ---- */
#define FLAG_IPV4               1u
#define FLAG_IPV6               2u
#define FLAG_TCP                4u
#define FLAG_UDP                8u
#define FLAG_BYPASS_PRIVATE     16u
#define FLAG_INCLUDE_SRC        32u
#define FLAG_EXCLUDE_SRC        64u
#define FLAG_INCLUDE_MAC        128u
#define FLAG_EXCLUDE_MAC        256u
#define FLAG_BYPASS_PORT        512u
#define FLAG_FAKEIP             1024u
#define FLAG_HOST               2048u
#define FLAG_BYPASS_CIDR        4096u
#define FLAG_FORCE              8192u
#define FLAG_UID_POLICY         16384u
#define FLAG_UID_DEFAULT_BYPASS 32768u

/* ---- dns modes (control.dns_mode) ---- */
#define DNS_HIJACK  0u
#define DNS_RESPECT 1u
#define DNS_OFF     2u

/* ---- policy action values (uid policy map, udp_flow value) ---- */
#define ACTION_INTERCEPT 1u
#define ACTION_BYPASS    2u

/* socket_bypass value bits */
#define SOCKET_BYPASS_SELF 1u

/* cgroup orig_value.flags bits */
#define ORIG_FLAG_CONNECTED_UDP 1u

/* ---- stats indices (shared_stats / cgroup_stats, PERCPU_ARRAY of u64) ---- */
#define STAT_INTERCEPT      0u
#define STAT_BYPASS         1u
#define STAT_TOKEN_FAIL     2u
#define STAT_REWRITE_FAIL   3u
#define STAT_EGRESS_RESTORE 4u
#define STAT_EGRESS_MISS    5u
#define STAT_DNS_HIJACK     6u
#define STAT_FAKEIP         7u
#define STAT_COUNT          8u

/* fakeip_icmp_stats indices */
#define ICMP_STAT_REPLY 0u
#define ICMP_STAT_PASS  1u
#define ICMP_STAT_FAIL  2u
#define ICMP_STAT_SEEN  3u
#define ICMP_STAT_COUNT 4u

/* ---- map types / update flags (values from linux/bpf.h) ---- */
#define BPF_MAP_TYPE_HASH         1u
#define BPF_MAP_TYPE_ARRAY        2u
#define BPF_MAP_TYPE_PERCPU_ARRAY 6u
#define BPF_MAP_TYPE_LRU_HASH     9u
#define BPF_MAP_TYPE_LPM_TRIE     11u

#define BPF_ANY     0u
#define BPF_NOEXIST 1u
#define BPF_EXIST   2u

#define BPF_F_NO_PREALLOC 1u /* required for LPM_TRIE */

#define BPF_F_PSEUDO_HDR    (1ull << 4)
#define BPF_F_MARK_MANGLED_0 (1ull << 5)
#define BPF_F_IPV6          (1ull << 7)

/* TC return codes */
#define TC_ACT_OK   0
#define TC_ACT_SHOT 2

#define IPPROTO_ICMP   1u
#define IPPROTO_TCP    6u
#define IPPROTO_UDP    17u
#define IPPROTO_ICMPV6 58u

#define ETH_P_IP   0x0800u
#define ETH_P_IPV6 0x86ddu
#define ETH_P_VLAN 0x8100u
#define ETH_P_QINQ 0x88a8u

/* ---- legacy map definition, parsed by the loader from SEC("maps") ---- */
struct bpf_map_def {
	unsigned int type;
	unsigned int key_size;
	unsigned int value_size;
	unsigned int max_entries;
	unsigned int map_flags;
};

#define DEFINE_MAP(name, map_type, ksize, vsize, maxe, mflags) \
	SEC("maps") struct bpf_map_def name = { \
		.type = (map_type), \
		.key_size = (ksize), \
		.value_size = (vsize), \
		.max_entries = (maxe), \
		.map_flags = (mflags), \
	}

/* ---- helpers (ids from linux/bpf.h __BPF_FUNC_MAPPER) ---- */
static void *(*const bpf_map_lookup_elem)(void *map, const void *key) =
	(void *)1;
static long (*const bpf_map_update_elem)(void *map, const void *key,
					 const void *value, u64 flags) =
	(void *)2;
static long (*const bpf_map_delete_elem)(void *map, const void *key) =
	(void *)3;
static u64 (*const bpf_ktime_get_ns)(void) = (void *)5;
static long (*const bpf_skb_store_bytes)(void *skb, u32 off, const void *from,
					 u32 len, u64 flags) = (void *)9;
static long (*const bpf_l3_csum_replace)(void *skb, u32 off, u64 from,
					 u64 to, u64 flags) = (void *)10;
static long (*const bpf_l4_csum_replace)(void *skb, u32 off, u64 from,
					 u64 to, u64 flags) = (void *)11;
static u64 (*const bpf_get_current_pid_tgid)(void) = (void *)14;
static u64 (*const bpf_get_current_uid_gid)(void) = (void *)15;
static long (*const bpf_redirect)(u32 ifindex, u64 flags) = (void *)23;
static long (*const bpf_skb_load_bytes)(const void *skb, u32 off, void *to,
					u32 len) = (void *)26;
static long (*const bpf_skb_pull_data)(void *skb, u32 len) = (void *)39;
static u64 (*const bpf_get_socket_cookie)(void *ctx) = (void *)46;

/* ---- control snapshot: shared_control / cgroup_control / icmp control ---- */
/* 96 bytes. Address fields hold raw network-order bytes in memory. */
struct meow_control {
	u32 enabled;
	u32 flags;
	u16 listener_port; /* host order */
	u16 dns_mode;
	u32 udp_timeout; /* seconds */
	u32 token_v4_prefix;
	u32 token_v4_mask;
	u8 token_v6_prefix[16]; /* /64 prefix in first 8 bytes */
	u32 fakeip_v4_prefix;
	u32 fakeip_v4_mask;
	u8 fakeip_v6_prefix[16];
	u8 fakeip_v6_mask[16];
	u32 generation;
	u32 reserved[3];
};

/* ---- shared (packet rewrite) flow state ---- */
struct shared_orig_key { /* 44 bytes */
	u32 ifindex;
	u8 family;
	u8 proto;
	u16 client_port; /* network-order bytes */
	u16 orig_port;   /* network-order bytes */
	u16 pad;
	u8 client_addr[16];
	u8 orig_addr[16];
};

struct shared_token_value { /* 40 bytes */
	u8 token_addr[16];
	u64 generation;
	u64 last_seen_ns;
	u8 src_mac[6];
	u16 pad;
};

struct shared_listener_key { /* 40 bytes */
	u8 family;
	u8 proto;
	u16 listener_port; /* network-order bytes */
	u16 client_port;   /* network-order bytes */
	u16 pad;
	u8 token_addr[16];
	u8 client_addr[16];
};

struct shared_orig_value { /* 40 bytes */
	u8 family;
	u8 proto;
	u16 port; /* network-order bytes */
	u32 ifindex;
	u8 addr[16];
	u64 generation;
	u8 src_mac[6];
	u16 pad;
};

/* ---- cgroup (sockaddr rewrite) state ---- */
struct cgroup_listener_key { /* 24 bytes */
	u8 family;
	u8 proto;
	u16 listener_port; /* network-order bytes */
	u32 pad;
	u8 token_addr[16];
};

struct cgroup_orig_value { /* 40 bytes; also udp_peer value */
	u8 family;
	u8 proto;
	u16 port; /* network-order bytes */
	u32 flags; /* bit0: connected UDP */
	u8 addr[16];
	u64 cookie;
	u64 created_ns;
};

struct udp_flow_key { /* 32 bytes */
	u64 cookie;
	u8 family;
	u8 proto;
	u16 port; /* network-order bytes */
	u32 pad;
	u8 addr[16];
};

struct udp_flow_value { /* 32 bytes */
	u8 action; /* ACTION_INTERCEPT / ACTION_BYPASS */
	u8 pad[3];
	u32 last_seen_sec;
	u8 token_addr[16];
	u32 reserved;
	u32 pad2;
};

/* ---- LPM / hash policy keys ---- */
struct lpm_key_v4 { /* value: u8 */
	u32 prefixlen;
	u8 addr[4];
};

struct lpm_key_v6 { /* value: u8 */
	u32 prefixlen;
	u8 addr[16];
};

struct lpm_key_uid { /* value: u8 action */
	u32 prefixlen;
	u32 uid;
};

/* bypass_port key: u32 (proto << 16) | port_host_order, value u8.
 * mac key: u8[6], value u8. socket_bypass key: u64 cookie, value u32. */

_Static_assert(sizeof(struct meow_control) == 96, "control size");
_Static_assert(sizeof(struct shared_orig_key) == 44, "orig_key size");
_Static_assert(sizeof(struct shared_token_value) == 40, "token_value size");
_Static_assert(sizeof(struct shared_listener_key) == 40, "listener_key size");
_Static_assert(sizeof(struct shared_orig_value) == 40, "orig_value size");
_Static_assert(sizeof(struct cgroup_listener_key) == 24, "cg listener_key");
_Static_assert(sizeof(struct cgroup_orig_value) == 40, "cg orig_value");
_Static_assert(sizeof(struct udp_flow_key) == 32, "udp_flow_key size");
_Static_assert(sizeof(struct udp_flow_value) == 32, "udp_flow_value size");
_Static_assert(sizeof(struct lpm_key_v4) == 8, "lpm v4 key");
_Static_assert(sizeof(struct lpm_key_v6) == 20, "lpm v6 key");
_Static_assert(sizeof(struct lpm_key_uid) == 8, "lpm uid key");

/* ---- minimal ctx layouts (field order from linux/bpf.h) ---- */
struct __sk_buff {
	u32 len;
	u32 pkt_type;
	u32 mark;
	u32 queue_mapping;
	u32 protocol;
	u32 vlan_present;
	u32 vlan_tci;
	u32 vlan_proto;
	u32 priority;
	u32 ingress_ifindex;
	u32 ifindex;
	u32 tc_index;
	u32 cb[5];
	u32 hash;
	u32 tc_classid;
	u32 data;
	u32 data_end;
};

struct bpf_sock_addr {
	u32 user_family;
	u32 user_ip4;     /* network order, read/write */
	u32 user_ip6[4];  /* network order, read/write */
	u32 user_port;    /* network order (be16 zero-extended), read/write */
	u32 family;
	u32 type;
	u32 protocol;
	u32 msg_src_ip4;
	u32 msg_src_ip6[4];
	void *sk;
};

struct bpf_sock {
	u32 bound_dev_if;
	u32 family;
	u32 type;
	u32 protocol;
	u32 mark;
	u32 priority;
	u32 src_ip4;
	u32 src_ip6[4];
	u32 src_port;
	u16 dst_port;
	u16 pad;
	u32 dst_ip4;
	u32 dst_ip6[4];
	u32 state;
	s32 rx_queue_mapping;
};

/* ---- byte utilities (bounded loops, verifier friendly) ---- */

/* n must be <= 48 (largest zeroed object is shared_orig_key, 44B) */
__always_inline void mem_zero(u8 *dst, u32 n)
{
	u32 i;
#pragma clang loop unroll(full)
	for (i = 0; i < 48; i++) {
		if (i < n)
			dst[i] = 0;
	}
}

/* n must be <= 16 (addresses and MACs only) */
__always_inline void mem_copy(u8 *dst, const u8 *src, u32 n)
{
	u32 i;
#pragma clang loop unroll(full)
	for (i = 0; i < 16; i++) {
		if (i < n)
			dst[i] = src[i];
	}
}

__always_inline int mem_equal(const u8 *a, const u8 *b, u32 n)
{
	u32 i;
	u32 diff = 0;
#pragma clang loop unroll(full)
	for (i = 0; i < 16; i++) {
		if (i < n)
			diff |= (u32)(a[i] ^ b[i]);
	}
	return diff == 0;
}

/* host-order value of a big-endian 16-bit field stored as bytes */
__always_inline u16 load_be16(const u8 *p)
{
	return (u16)(((u16)p[0] << 8) | (u16)p[1]);
}

__always_inline void store_be16(u8 *p, u16 v)
{
	p[0] = (u8)(v >> 8);
	p[1] = (u8)v;
}

/* raw in-memory u16/u32 whose bytes are the given network-order bytes */
__always_inline u16 raw_u16(const u8 *p)
{
	u16 v;
	__builtin_memcpy(&v, p, 2);
	return v;
}

__always_inline u32 raw_u32(const u8 *p)
{
	u32 v;
	__builtin_memcpy(&v, p, 4);
	return v;
}

__always_inline u64 raw_u64(const u8 *p)
{
	u64 v;
	__builtin_memcpy(&v, p, 8);
	return v;
}

/* ---- hash for token derivation (FNV-1a 64 + splitmix64 finalizer) ---- */

__always_inline u64 hash_bytes(u64 h, const u8 *p, u32 n)
{
	u32 i;
#pragma clang loop unroll(full)
	for (i = 0; i < 16; i++) {
		if (i < n) {
			h ^= (u64)p[i];
			h *= 0x100000001b3ull;
		}
	}
	return h;
}

__always_inline u64 hash_u64(u64 h, u64 v)
{
	u32 i;
#pragma clang loop unroll(full)
	for (i = 0; i < 8; i++) {
		h ^= (v >> (i * 8)) & 0xffull;
		h *= 0x100000001b3ull;
	}
	return h;
}

__always_inline u64 hash_finish(u64 h)
{
	h ^= h >> 30;
	h *= 0xbf58476d1ce4e5b9ull;
	h ^= h >> 27;
	h *= 0x94d049bb133111ebull;
	h ^= h >> 31;
	return h;
}

#define HASH_SEED 0xcbf29ce484222325ull

/*
 * Derive a token address inside the configured token segment.
 * family 4: prefix/mask from control, host bits from hash.
 * family 6: /64 prefix, low 64 bits from hash.
 * out is always 16 bytes (v4 in first 4, rest zero).
 */
__always_inline void derive_token(const struct meow_control *ctl, u8 family,
				  u64 hash, u8 *out)
{
	__builtin_memset(out, 0, 16);
	if (family == 4) {
		u32 prefix = ctl->token_v4_prefix;
		u32 mask = ctl->token_v4_mask;
		u32 hostmask = ~mask;
		u32 token = (prefix & mask) | ((u32)hash & hostmask);
		if ((token & hostmask) == 0 && hostmask != 0)
			token |= hostmask & (~hostmask + 1u);
		__builtin_memcpy(out, &token, 4);
	} else {
		__builtin_memcpy(out, ctl->token_v6_prefix, 8);
		if (hash == 0)
			hash = 1;
		__builtin_memcpy(out + 8, &hash, 8);
	}
}

__always_inline int addr_in_token_segment(const struct meow_control *ctl,
					  u8 family, const u8 *addr)
{
	if (family == 4)
		return (raw_u32(addr) & ctl->token_v4_mask) ==
		       (ctl->token_v4_prefix & ctl->token_v4_mask);
	return raw_u64(addr) == raw_u64(ctl->token_v6_prefix);
}

__always_inline int addr_in_fakeip(const struct meow_control *ctl, u8 family,
				   const u8 *addr)
{
	if (family == 4)
		return (raw_u32(addr) & ctl->fakeip_v4_mask) ==
		       (ctl->fakeip_v4_prefix & ctl->fakeip_v4_mask);
	return (raw_u64(addr) & raw_u64(ctl->fakeip_v6_mask)) ==
		       (raw_u64(ctl->fakeip_v6_prefix) &
			raw_u64(ctl->fakeip_v6_mask)) &&
	       (raw_u64(addr + 8) & raw_u64(ctl->fakeip_v6_mask + 8)) ==
		       (raw_u64(ctl->fakeip_v6_prefix + 8) &
			raw_u64(ctl->fakeip_v6_mask + 8));
}

/* ---- address classification ---- */

/* Safety gateway: unspecified / loopback / multicast / reserved dst. */
__always_inline int addr_is_reserved(u8 family, const u8 *a)
{
	if (family == 4) {
		if (a[0] == 0 || a[0] == 127)
			return 1;
		if (a[0] >= 224) /* multicast 224/4 + reserved 240/4 + bcast */
			return 1;
		return 0;
	}
	/* ::/128, ::1/128, ff00::/8 */
	if (a[0] == 0xff)
		return 1;
	if (raw_u64(a) == 0 && raw_u32(a + 8) == 0 && a[12] == 0 &&
	    a[13] == 0 && a[14] == 0 && (a[15] == 0 || a[15] == 1))
		return 1;
	return 0;
}

/* bypass-private-address set from the spec:
 * 10/8, 172.16/12, 192.168/16, 100.64/10, 169.254/16, fc00::/7, fe80::/10 */
__always_inline int addr_is_private(u8 family, const u8 *a)
{
	if (family == 4) {
		if (a[0] == 10)
			return 1;
		if (a[0] == 172 && (a[1] & 0xf0) == 16)
			return 1;
		if (a[0] == 192 && a[1] == 168)
			return 1;
		if (a[0] == 100 && (a[1] & 0xc0) == 64)
			return 1;
		if (a[0] == 169 && a[1] == 254)
			return 1;
		return 0;
	}
	if ((a[0] & 0xfe) == 0xfc)
		return 1;
	if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80)
		return 1;
	return 0;
}

__always_inline int addr_is_v4_mapped(const u8 *a)
{
	return raw_u64(a) == 0 && a[8] == 0 && a[9] == 0 && a[10] == 0xff &&
	       a[11] == 0xff;
}

/*
 * Incremental ones-complement checksum update (RFC 1624):
 * HC' = ~(~HC + ~m + m'). All values are raw in-memory u16s (network
 * byte order as stored in the packet); byte-swapping every term is an
 * automorphism of ones-complement addition, so this is endian-safe.
 * The packet programs themselves use bpf_l3/l4_csum_replace so the
 * skb checksum state stays consistent; this is for completeness and
 * for any future direct-write path.
 */
__always_inline u16 csum_replace16(u16 csum, u16 old_word, u16 new_word)
{
	u32 sum = (u32)(u16)~csum + (u32)(u16)~old_word + (u32)new_word;
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return (u16)~sum;
}

/* ---- map lookup helpers ---- */

__always_inline void stat_inc(void *stats_map, u32 idx)
{
	u64 *v = bpf_map_lookup_elem(stats_map, &idx);
	if (v)
		*v += 1;
}

__always_inline int lpm_lookup4(void *map, const u8 *addr)
{
	struct lpm_key_v4 key;
	key.prefixlen = 32;
	__builtin_memcpy(key.addr, addr, 4);
	return bpf_map_lookup_elem(map, &key) != (void *)0;
}

__always_inline int lpm_lookup6(void *map, const u8 *addr)
{
	struct lpm_key_v6 key;
	key.prefixlen = 128;
	__builtin_memcpy(key.addr, addr, 16);
	return bpf_map_lookup_elem(map, &key) != (void *)0;
}

__always_inline int lpm_lookup_addr(void *map4, void *map6, u8 family,
				    const u8 *addr)
{
	if (family == 4)
		return lpm_lookup4(map4, addr);
	return lpm_lookup6(map6, addr);
}

__always_inline int bypass_port_hit(void *map, u8 proto, u16 dport_host)
{
	u32 key = ((u32)proto << 16) | (u32)dport_host;
	return bpf_map_lookup_elem(map, &key) != (void *)0;
}

#endif /* MEOW_EBPF_ABI_H */
