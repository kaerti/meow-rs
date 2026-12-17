/*
 * meow-plus eBPF inbound, shared role (packet rewrite data plane).
 *
 * TC ingress on a downstream interface: policy decision, then rewrite
 * the destination to a per-flow token address + listener port so the
 * packet enters the local stack and reaches the internal listener.
 * TC egress: restore the original source address/port on replies.
 *
 * Clean-room implementation from design/02-ebpf-spec.md section 2.
 * Decision order (spec 2.3, as pinned by the loader ABI contract):
 *   parse / non-IP / fragment / DHCP / reserved dst -> pass
 *   family or protocol not enabled                  -> pass
 *   destination already a token                     -> pass
 *   host destination                                -> pass
 *   force CIDR / fake-ip segment                    -> intercept
 *   DNS hijack mode, dst port 53                    -> intercept
 *   source MAC/CIDR policy (exclude wins; include
 *     non-empty must hit MAC or CIDR)               -> pass if excluded
 *   DNS respect mode, dst port 53                   -> intercept
 *   bypass port / private / bypass CIDR             -> pass
 *   otherwise                                       -> intercept
 */
#include "abi.h"

char _license[] SEC("license") = "GPL";

DEFINE_MAP(shared_control, BPF_MAP_TYPE_ARRAY, 4,
	   sizeof(struct meow_control), 1, 0);
DEFINE_MAP(shared_flow_by_original, BPF_MAP_TYPE_HASH,
	   sizeof(struct shared_orig_key), sizeof(struct shared_token_value),
	   65536, 0);
DEFINE_MAP(shared_flow_by_token, BPF_MAP_TYPE_HASH,
	   sizeof(struct shared_listener_key),
	   sizeof(struct shared_orig_value), 65536, 0);
DEFINE_MAP(shared_bypass_ipv4, BPF_MAP_TYPE_LPM_TRIE,
	   sizeof(struct lpm_key_v4), 1, 65536, BPF_F_NO_PREALLOC);
DEFINE_MAP(shared_bypass_ipv6, BPF_MAP_TYPE_LPM_TRIE,
	   sizeof(struct lpm_key_v6), 1, 65536, BPF_F_NO_PREALLOC);
DEFINE_MAP(shared_force_ipv4, BPF_MAP_TYPE_LPM_TRIE,
	   sizeof(struct lpm_key_v4), 1, 8192, BPF_F_NO_PREALLOC);
DEFINE_MAP(shared_force_ipv6, BPF_MAP_TYPE_LPM_TRIE,
	   sizeof(struct lpm_key_v6), 1, 8192, BPF_F_NO_PREALLOC);
DEFINE_MAP(shared_include_src4, BPF_MAP_TYPE_LPM_TRIE,
	   sizeof(struct lpm_key_v4), 1, 4096, BPF_F_NO_PREALLOC);
DEFINE_MAP(shared_include_src6, BPF_MAP_TYPE_LPM_TRIE,
	   sizeof(struct lpm_key_v6), 1, 4096, BPF_F_NO_PREALLOC);
DEFINE_MAP(shared_exclude_src4, BPF_MAP_TYPE_LPM_TRIE,
	   sizeof(struct lpm_key_v4), 1, 4096, BPF_F_NO_PREALLOC);
DEFINE_MAP(shared_exclude_src6, BPF_MAP_TYPE_LPM_TRIE,
	   sizeof(struct lpm_key_v6), 1, 4096, BPF_F_NO_PREALLOC);
DEFINE_MAP(shared_include_mac, BPF_MAP_TYPE_HASH, 6, 1, 1024, 0);
DEFINE_MAP(shared_exclude_mac, BPF_MAP_TYPE_HASH, 6, 1, 1024, 0);
DEFINE_MAP(shared_host4, BPF_MAP_TYPE_LPM_TRIE, sizeof(struct lpm_key_v4),
	   1, 4096, BPF_F_NO_PREALLOC);
DEFINE_MAP(shared_host6, BPF_MAP_TYPE_LPM_TRIE, sizeof(struct lpm_key_v6),
	   1, 4096, BPF_F_NO_PREALLOC);
DEFINE_MAP(shared_bypass_port, BPF_MAP_TYPE_HASH, 4, 1, 4096, 0);
DEFINE_MAP(shared_stats, BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, STAT_COUNT, 0);

#define REASON_NORMAL 0
#define REASON_FORCE  1
#define REASON_FAKEIP 2
#define REASON_DNS    3

struct pkt_info {
	u8 src[16];
	u8 dst[16];
	u8 src_mac[6];
	u8 family;
	u8 proto;
	u16 sport; /* host order */
	u16 dport; /* host order */
	u16 l3off;
	u16 l4off;
};

/*
 * Parse Ethernet (+ up to two VLAN tags) / IPv4 / IPv6 (+ extension
 * headers) / TCP|UDP ports via direct packet access.
 * Returns 1 when info is filled, 0 when the packet must pass untouched
 * (non-IP, non-TCP/UDP, fragment, truncated headers).
 */
__always_inline int parse_packet(struct __sk_buff *skb,
				 struct pkt_info *info)
{
	u8 *data = (u8 *)(long)skb->data;
	u8 *data_end = (u8 *)(long)skb->data_end;
	u32 off = 14;
	u16 ethertype;
	u32 i;

	if (data + 14 > data_end)
		return 0;
	__builtin_memcpy(info->src_mac, data + 6, 6);
	ethertype = load_be16(data + 12);
#pragma clang loop unroll(full)
	for (i = 0; i < 2; i++) {
		if (ethertype != ETH_P_VLAN && ethertype != ETH_P_QINQ)
			break;
		if (data + off + 4 > data_end)
			return 0;
		ethertype = load_be16(data + off + 2);
		off += 4;
	}
	info->l3off = (u16)off;
	__builtin_memset(info->src, 0, 16);
	__builtin_memset(info->dst, 0, 16);

	if (ethertype == ETH_P_IP) {
		u32 ihl;
		u16 frag;
		if (data + off + 20 > data_end)
			return 0;
		if ((data[off] >> 4) != 4)
			return 0;
		ihl = (u32)(data[off] & 0x0f) * 4;
		if (ihl < 20 || data + off + ihl > data_end)
			return 0;
		frag = load_be16(data + off + 6);
		if (frag & 0x3fff) /* MF set or fragment offset != 0 */
			return 0;
		info->family = 4;
		info->proto = data[off + 9];
		__builtin_memcpy(info->src, data + off + 12, 4);
		__builtin_memcpy(info->dst, data + off + 16, 4);
		info->l4off = (u16)(off + ihl);
	} else if (ethertype == ETH_P_IPV6) {
		u32 l4;
		u8 next;
		if (data + off + 40 > data_end)
			return 0;
		if ((data[off] >> 4) != 6)
			return 0;
		info->family = 6;
		next = data[off + 6];
		__builtin_memcpy(info->src, data + off + 8, 16);
		__builtin_memcpy(info->dst, data + off + 24, 16);
		l4 = off + 40;
#pragma clang loop unroll(full)
		for (i = 0; i < 4; i++) {
			u32 hlen;
			if (next == IPPROTO_TCP || next == IPPROTO_UDP)
				break;
			if (data + l4 + 8 > data_end)
				return 0;
			if (next == 0 || next == 43 || next == 60) {
				/* hop-by-hop / routing / dest options */
				hlen = ((u32)data[l4 + 1] + 1) * 8;
			} else if (next == 44) { /* fragment */
				u16 f = load_be16(data + l4 + 2);
				if (f & 0xfff9) /* offset or M: non-atomic */
					return 0;
				hlen = 8;
			} else if (next == 51) { /* AH */
				hlen = ((u32)data[l4 + 1] + 2) * 4;
			} else {
				return 0; /* ESP and anything else: pass */
			}
			next = data[l4];
			l4 += hlen;
			if (l4 > 512)
				return 0;
		}
		info->proto = next;
		info->l4off = (u16)l4;
	} else {
		return 0;
	}

	if (info->proto != IPPROTO_TCP && info->proto != IPPROTO_UDP)
		return 0;
	if (data + info->l4off + 4 > data_end)
		return 0;
	info->sport = load_be16(data + info->l4off);
	info->dport = load_be16(data + info->l4off + 2);
	return 1;
}

__always_inline const struct meow_control *load_control(void)
{
	u32 zero = 0;
	return bpf_map_lookup_elem(&shared_control, &zero);
}

__always_inline int family_proto_enabled(const struct meow_control *ctl,
					 const struct pkt_info *info)
{
	if (info->family == 4 && !(ctl->flags & FLAG_IPV4))
		return 0;
	if (info->family == 6 && !(ctl->flags & FLAG_IPV6))
		return 0;
	if (info->proto == IPPROTO_TCP && !(ctl->flags & FLAG_TCP))
		return 0;
	if (info->proto == IPPROTO_UDP && !(ctl->flags & FLAG_UDP))
		return 0;
	return 1;
}

__always_inline int is_dhcp(const struct pkt_info *info)
{
	if (info->proto != IPPROTO_UDP)
		return 0;
	if (info->family == 4)
		return info->sport == 67 || info->sport == 68 ||
		       info->dport == 67 || info->dport == 68;
	return info->sport == 546 || info->sport == 547 ||
	       info->dport == 546 || info->dport == 547;
}

/*
 * Rewrite one address field + the adjacent port field, fixing the IPv4
 * header checksum and the L4 checksum incrementally.
 * addr_off/port_off point at the fields to replace; old_addr/new_addr
 * are 16-byte buffers (v4 uses first 4). UDP zero checksum (IPv4) is
 * preserved. Caller must have bounds-checked the L4 checksum field.
 * Returns 0 on success.
 */
__always_inline int rewrite_addr_port(struct __sk_buff *skb,
				      const struct pkt_info *info,
				      u32 addr_off, u32 port_off,
				      const u8 *old_addr, const u8 *new_addr,
				      u16 old_port_host, u16 new_port_host)
{
	u8 *data = (u8 *)(long)skb->data;
	u8 *data_end = (u8 *)(long)skb->data_end;
	u32 csum_off = info->l4off + (info->proto == IPPROTO_TCP ? 16 : 6);
	u8 old_port_b[2], new_port_b[2];
	u64 l4_flags;
	u32 i, words;

	if (data + csum_off + 2 > data_end)
		return -1;
	store_be16(old_port_b, old_port_host);
	store_be16(new_port_b, new_port_host);

	l4_flags = BPF_F_PSEUDO_HDR;
	if (info->family == 6)
		l4_flags |= BPF_F_IPV6;
	if (info->proto == IPPROTO_UDP)
		l4_flags |= BPF_F_MARK_MANGLED_0;

	/* L4 checksum: address words (pseudo-header) + port word.
	 * Skip entirely for IPv4 UDP with a zero checksum. */
	if (!(info->proto == IPPROTO_UDP && info->family == 4 &&
	      data[csum_off] == 0 && data[csum_off + 1] == 0)) {
		words = info->family == 4 ? 1 : 4;
#pragma clang loop unroll(full)
		for (i = 0; i < 4; i++) {
			if (i >= words)
				break;
			if (bpf_l4_csum_replace(
				    skb, csum_off,
				    raw_u32(old_addr + i * 4),
				    raw_u32(new_addr + i * 4),
				    l4_flags | 4) != 0)
				return -1;
		}
		if (bpf_l4_csum_replace(skb, csum_off, raw_u16(old_port_b),
					raw_u16(new_port_b),
					(info->proto == IPPROTO_UDP ?
						 BPF_F_MARK_MANGLED_0 :
						 0) |
						2) != 0)
			return -1;
	}
	/* IPv4 header checksum covers the address change. */
	if (info->family == 4) {
		if (bpf_l3_csum_replace(skb, info->l3off + 10,
					raw_u32(old_addr), raw_u32(new_addr),
					4) != 0)
			return -1;
	}
	if (bpf_skb_store_bytes(skb, addr_off, new_addr,
				info->family == 4 ? 4 : 16, 0) != 0)
		return -1;
	if (bpf_skb_store_bytes(skb, port_off, new_port_b, 2, 0) != 0)
		return -1;
	return 0;
}

/*
 * Find or allocate the token for this flow and record both directions.
 * On success token_out holds the token address. Returns 0 on success.
 */
__always_inline int flow_token(struct __sk_buff *skb,
			       const struct meow_control *ctl,
			       const struct pkt_info *info, u8 *token_out)
{
	struct shared_orig_key okey;
	struct shared_listener_key lkey;
	struct shared_token_value *tval;
	u32 ifindex = skb->ingress_ifindex ? skb->ingress_ifindex
					   : skb->ifindex;
	u64 now = bpf_ktime_get_ns();
	u32 attempt;

	__builtin_memset(&okey, 0, sizeof(okey));
	okey.ifindex = ifindex;
	okey.family = info->family;
	okey.proto = info->proto;
	store_be16((u8 *)&okey.client_port, info->sport);
	store_be16((u8 *)&okey.orig_port, info->dport);
	__builtin_memcpy(okey.client_addr, info->src, 16);
	__builtin_memcpy(okey.orig_addr, info->dst, 16);

	tval = bpf_map_lookup_elem(&shared_flow_by_original, &okey);
	if (tval) {
		__builtin_memcpy(token_out, tval->token_addr, 16);
		/* Throttled activity update (1s) for the userspace sweep. */
		if (now - tval->last_seen_ns > 1000000000ull) {
			tval->last_seen_ns = now;
			__builtin_memcpy(tval->src_mac, info->src_mac, 6);
		}
		/* Re-create the reverse entry if it was swept. */
		__builtin_memset(&lkey, 0, sizeof(lkey));
		lkey.family = info->family;
		lkey.proto = info->proto;
		store_be16((u8 *)&lkey.listener_port, ctl->listener_port);
		store_be16((u8 *)&lkey.client_port, info->sport);
		__builtin_memcpy(lkey.token_addr, token_out, 16);
		__builtin_memcpy(lkey.client_addr, info->src, 16);
		if (!bpf_map_lookup_elem(&shared_flow_by_token, &lkey)) {
			struct shared_orig_value oval;
			__builtin_memset(&oval, 0, sizeof(oval));
			oval.family = info->family;
			oval.proto = info->proto;
			store_be16((u8 *)&oval.port, info->dport);
			oval.ifindex = ifindex;
			__builtin_memcpy(oval.addr, info->dst, 16);
			oval.generation = ctl->generation;
			__builtin_memcpy(oval.src_mac, info->src_mac, 6);
			bpf_map_update_elem(&shared_flow_by_token, &lkey,
					    &oval, BPF_NOEXIST);
		}
		return 0;
	}

#pragma clang loop unroll(full)
	for (attempt = 0; attempt < 8; attempt++) {
		struct shared_orig_value oval;
		struct shared_token_value ntval;
		u64 h = HASH_SEED;

		h = hash_u64(h, raw_u64(info->src));
		h = hash_u64(h, raw_u64(info->src + 8));
		h = hash_u64(h, raw_u64(info->dst));
		h = hash_u64(h, raw_u64(info->dst + 8));
		h = hash_u64(h, ((u64)info->sport << 48) |
					((u64)info->dport << 32) |
					((u64)info->proto << 24) |
					((u64)info->family << 16) |
					(u64)(ifindex & 0xffff));
		h = hash_u64(h, ((u64)ctl->generation << 32) | attempt);
		h = hash_finish(h);
		derive_token(ctl, info->family, h, token_out);

		__builtin_memset(&lkey, 0, sizeof(lkey));
		lkey.family = info->family;
		lkey.proto = info->proto;
		store_be16((u8 *)&lkey.listener_port, ctl->listener_port);
		store_be16((u8 *)&lkey.client_port, info->sport);
		__builtin_memcpy(lkey.token_addr, token_out, 16);
		__builtin_memcpy(lkey.client_addr, info->src, 16);

		__builtin_memset(&oval, 0, sizeof(oval));
		oval.family = info->family;
		oval.proto = info->proto;
		store_be16((u8 *)&oval.port, info->dport);
		oval.ifindex = ifindex;
		__builtin_memcpy(oval.addr, info->dst, 16);
		oval.generation = ctl->generation;
		__builtin_memcpy(oval.src_mac, info->src_mac, 6);

		/* Claim the token first; a collision retries with a new
		 * salt instead of stealing another flow's token. */
		if (bpf_map_update_elem(&shared_flow_by_token, &lkey, &oval,
					BPF_NOEXIST) != 0)
			continue;

		__builtin_memset(&ntval, 0, sizeof(ntval));
		__builtin_memcpy(ntval.token_addr, token_out, 16);
		ntval.generation = ctl->generation;
		ntval.last_seen_ns = now;
		__builtin_memcpy(ntval.src_mac, info->src_mac, 6);
		if (bpf_map_update_elem(&shared_flow_by_original, &okey,
					&ntval, BPF_ANY) != 0) {
			bpf_map_delete_elem(&shared_flow_by_token, &lkey);
			continue;
		}
		return 0;
	}
	return -1;
}

/* Ingress policy decision. Returns 1 to intercept (reason set), 0 to pass. */
__always_inline int ingress_decide(const struct meow_control *ctl,
				   const struct pkt_info *info, u32 *reason)
{
	*reason = REASON_NORMAL;

	if (!family_proto_enabled(ctl, info))
		return 0;
	/* Already redirected (e.g. looped back): never re-intercept. */
	if (addr_in_token_segment(ctl, info->family, info->dst) &&
	    info->dport == ctl->listener_port)
		return 0;
	/* Host destinations win over fake-ip / force. */
	if ((ctl->flags & FLAG_HOST) &&
	    lpm_lookup_addr(&shared_host4, &shared_host6, info->family,
			    info->dst))
		return 0;
	if ((ctl->flags & FLAG_FORCE) &&
	    lpm_lookup_addr(&shared_force_ipv4, &shared_force_ipv6,
			    info->family, info->dst)) {
		*reason = REASON_FORCE;
		return 1;
	}
	if ((ctl->flags & FLAG_FAKEIP) &&
	    addr_in_fakeip(ctl, info->family, info->dst)) {
		*reason = REASON_FAKEIP;
		return 1;
	}
	if (info->dport == 53 && ctl->dns_mode == DNS_HIJACK) {
		*reason = REASON_DNS;
		return 1;
	}
	/* Source policy: exclude always wins. */
	if ((ctl->flags & FLAG_EXCLUDE_MAC) &&
	    bpf_map_lookup_elem(&shared_exclude_mac, info->src_mac))
		return 0;
	if ((ctl->flags & FLAG_EXCLUDE_SRC) &&
	    lpm_lookup_addr(&shared_exclude_src4, &shared_exclude_src6,
			    info->family, info->src))
		return 0;
	if (ctl->flags & (FLAG_INCLUDE_MAC | FLAG_INCLUDE_SRC)) {
		int hit = 0;
		if ((ctl->flags & FLAG_INCLUDE_MAC) &&
		    bpf_map_lookup_elem(&shared_include_mac, info->src_mac))
			hit = 1;
		if (!hit && (ctl->flags & FLAG_INCLUDE_SRC) &&
		    lpm_lookup_addr(&shared_include_src4,
				    &shared_include_src6, info->family,
				    info->src))
			hit = 1;
		if (!hit)
			return 0;
	}
	if (info->dport == 53 && ctl->dns_mode == DNS_RESPECT) {
		*reason = REASON_DNS;
		return 1;
	}
	if ((ctl->flags & FLAG_BYPASS_PORT) &&
	    bypass_port_hit(&shared_bypass_port, info->proto, info->dport))
		return 0;
	if ((ctl->flags & FLAG_BYPASS_PRIVATE) &&
	    addr_is_private(info->family, info->dst))
		return 0;
	if ((ctl->flags & FLAG_BYPASS_CIDR) &&
	    lpm_lookup_addr(&shared_bypass_ipv4, &shared_bypass_ipv6,
			    info->family, info->dst))
		return 0;
	return 1;
}

SEC("tc")
int ingress(struct __sk_buff *skb)
{
	const struct meow_control *ctl = load_control();
	struct pkt_info info;
	u8 token[16];
	u32 reason = REASON_NORMAL;
	u32 dst_off;

	if (!ctl || !ctl->enabled)
		return TC_ACT_OK;
	/* Pull headers into the linear part for direct access. */
	bpf_skb_pull_data(skb, skb->len < 256 ? skb->len : 256);
	if (!parse_packet(skb, &info))
		return TC_ACT_OK;
	if (is_dhcp(&info) || addr_is_reserved(info.family, info.dst)) {
		stat_inc(&shared_stats, STAT_BYPASS);
		return TC_ACT_OK;
	}
	if (!ingress_decide(ctl, &info, &reason)) {
		stat_inc(&shared_stats, STAT_BYPASS);
		return TC_ACT_OK;
	}
	if (flow_token(skb, ctl, &info, token) != 0) {
		/* Availability over policy here: pass unproxied and count.
		 * The loader surfaces STAT_TOKEN_FAIL in diagnostics. */
		stat_inc(&shared_stats, STAT_TOKEN_FAIL);
		return TC_ACT_OK;
	}
	dst_off = info.l3off + (info.family == 4 ? 16 : 24);
	if (rewrite_addr_port(skb, &info, dst_off, info.l4off + 2, info.dst,
			      token, info.dport, ctl->listener_port) != 0) {
		stat_inc(&shared_stats, STAT_REWRITE_FAIL);
		return TC_ACT_SHOT;
	}
	stat_inc(&shared_stats, STAT_INTERCEPT);
	if (reason == REASON_DNS)
		stat_inc(&shared_stats, STAT_DNS_HIJACK);
	if (reason == REASON_FAKEIP)
		stat_inc(&shared_stats, STAT_FAKEIP);
	return TC_ACT_OK;
}

SEC("tc")
int egress(struct __sk_buff *skb)
{
	const struct meow_control *ctl = load_control();
	struct pkt_info info;
	struct shared_listener_key lkey;
	struct shared_orig_value *oval;
	u8 orig_addr[16];
	u16 orig_port;
	u32 src_off;

	if (!ctl || !ctl->enabled)
		return TC_ACT_OK;
	bpf_skb_pull_data(skb, skb->len < 256 ? skb->len : 256);
	if (!parse_packet(skb, &info))
		return TC_ACT_OK;
	/* Only replies from the internal listener carry a token source. */
	if (info.sport != ctl->listener_port ||
	    !addr_in_token_segment(ctl, info.family, info.src))
		return TC_ACT_OK;

	__builtin_memset(&lkey, 0, sizeof(lkey));
	lkey.family = info.family;
	lkey.proto = info.proto;
	store_be16((u8 *)&lkey.listener_port, ctl->listener_port);
	store_be16((u8 *)&lkey.client_port, info.dport);
	__builtin_memcpy(lkey.token_addr, info.src, 16);
	__builtin_memcpy(lkey.client_addr, info.dst, 16);

	oval = bpf_map_lookup_elem(&shared_flow_by_token, &lkey);
	if (!oval) {
		stat_inc(&shared_stats, STAT_EGRESS_MISS);
		return TC_ACT_OK;
	}
	__builtin_memcpy(orig_addr, oval->addr, 16);
	orig_port = load_be16((const u8 *)&oval->port);

	/* Refresh flow activity so the sweep keeps live UDP flows. */
	{
		struct shared_orig_key okey;
		struct shared_token_value *tval;
		u64 now = bpf_ktime_get_ns();

		__builtin_memset(&okey, 0, sizeof(okey));
		okey.ifindex = oval->ifindex;
		okey.family = info.family;
		okey.proto = info.proto;
		store_be16((u8 *)&okey.client_port, info.dport);
		store_be16((u8 *)&okey.orig_port, orig_port);
		__builtin_memcpy(okey.client_addr, info.dst, 16);
		__builtin_memcpy(okey.orig_addr, orig_addr, 16);
		tval = bpf_map_lookup_elem(&shared_flow_by_original, &okey);
		if (tval && now - tval->last_seen_ns > 1000000000ull)
			tval->last_seen_ns = now;
	}

	src_off = info.l3off + (info.family == 4 ? 12 : 8);
	if (rewrite_addr_port(skb, &info, src_off, info.l4off, info.src,
			      orig_addr, info.sport, orig_port) != 0) {
		stat_inc(&shared_stats, STAT_REWRITE_FAIL);
		return TC_ACT_SHOT;
	}
	stat_inc(&shared_stats, STAT_EGRESS_RESTORE);
	return TC_ACT_OK;
}
