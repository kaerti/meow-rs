/*
 * meow-plus eBPF inbound, local role (cgroup sockaddr data plane).
 *
 * connect4/6 and sendmsg4/6: policy decision, then rewrite the
 * destination to a per-flow token address + listener port. The original
 * destination is stored in tcp/udp redirect maps keyed by the token so
 * the internal listener can recover it. recvmsg4/6 restores the source
 * address of UDP replies. sock_release drops per-socket state.
 *
 * Clean-room implementation from design/02-ebpf-spec.md section 2.
 * Decision order (spec 2.3, as pinned by the loader ABI contract):
 *   own socket (cookie SELF bit, or own_tgid process) -> pass
 *   family or protocol not enabled                    -> pass
 *   UDP flow cache hit                                -> cached action
 *   reserved destination / host destination           -> pass
 *   force CIDR / fake-ip segment                      -> intercept
 *   DNS hijack mode, dst port 53                      -> intercept
 *   UID policy (bypass action, or default-bypass)      -> pass
 *   DNS respect mode, dst port 53                     -> intercept
 *   bypass port / private / bypass CIDR               -> pass
 *   otherwise                                         -> intercept
 * A UID "intercept" action only makes the flow eligible; the bypass
 * port/private/CIDR checks below it still apply.
 *
 * cgroup_control.reserved[0] is own_tgid (loader's pid, 0 = disabled):
 * sockets of that thread group always pass, covering every dial path
 * of the proxy process itself, in addition to per-socket cookie marks.
 */
#include "abi.h"

char _license[] SEC("license") = "GPL";

DEFINE_MAP(cgroup_control, BPF_MAP_TYPE_ARRAY, 4,
	   sizeof(struct meow_control), 1, 0);
DEFINE_MAP(cgroup_tcp_redirect, BPF_MAP_TYPE_LRU_HASH,
	   sizeof(struct cgroup_listener_key),
	   sizeof(struct cgroup_orig_value), 65536, 0);
DEFINE_MAP(cgroup_udp_redirect, BPF_MAP_TYPE_LRU_HASH,
	   sizeof(struct cgroup_listener_key),
	   sizeof(struct cgroup_orig_value), 65536, 0);
DEFINE_MAP(cgroup_udp_flow, BPF_MAP_TYPE_LRU_HASH,
	   sizeof(struct udp_flow_key), sizeof(struct udp_flow_value),
	   65536, 0);
DEFINE_MAP(cgroup_udp_peer, BPF_MAP_TYPE_LRU_HASH, 8,
	   sizeof(struct cgroup_orig_value), 65536, 0);
DEFINE_MAP(cgroup_socket_bypass, BPF_MAP_TYPE_LRU_HASH, 8, 4, 65536, 0);
DEFINE_MAP(cgroup_uid_policy, BPF_MAP_TYPE_LPM_TRIE,
	   sizeof(struct lpm_key_uid), 1, 8192, BPF_F_NO_PREALLOC);
DEFINE_MAP(cgroup_bypass_ipv4, BPF_MAP_TYPE_LPM_TRIE,
	   sizeof(struct lpm_key_v4), 1, 65536, BPF_F_NO_PREALLOC);
DEFINE_MAP(cgroup_bypass_ipv6, BPF_MAP_TYPE_LPM_TRIE,
	   sizeof(struct lpm_key_v6), 1, 65536, BPF_F_NO_PREALLOC);
DEFINE_MAP(cgroup_force_ipv4, BPF_MAP_TYPE_LPM_TRIE,
	   sizeof(struct lpm_key_v4), 1, 8192, BPF_F_NO_PREALLOC);
DEFINE_MAP(cgroup_force_ipv6, BPF_MAP_TYPE_LPM_TRIE,
	   sizeof(struct lpm_key_v6), 1, 8192, BPF_F_NO_PREALLOC);
DEFINE_MAP(cgroup_host4, BPF_MAP_TYPE_LPM_TRIE, sizeof(struct lpm_key_v4),
	   1, 4096, BPF_F_NO_PREALLOC);
DEFINE_MAP(cgroup_host6, BPF_MAP_TYPE_LPM_TRIE, sizeof(struct lpm_key_v6),
	   1, 4096, BPF_F_NO_PREALLOC);
DEFINE_MAP(cgroup_bypass_port, BPF_MAP_TYPE_HASH, 4, 1, 4096, 0);
DEFINE_MAP(cgroup_stats, BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, STAT_COUNT, 0);

#define REASON_NORMAL 0
#define REASON_FORCE  1
#define REASON_FAKEIP 2
#define REASON_DNS    3

#define SOCK_STREAM 1u
#define SOCK_DGRAM  2u

struct dst_info {
	u8 addr[16]; /* effective family; v4-mapped normalized to v4 */
	u8 family;   /* 4 or 6 (effective) */
	u8 proto;    /* IPPROTO_TCP / IPPROTO_UDP */
	u8 mapped;   /* socket is v6, address was v4-mapped */
	u8 pad;
	u16 dport; /* host order */
};

__always_inline const struct meow_control *load_control(void)
{
	u32 zero = 0;
	return bpf_map_lookup_elem(&cgroup_control, &zero);
}

__always_inline u8 ctx_proto(struct bpf_sock_addr *ctx)
{
	if (ctx->type == SOCK_STREAM)
		return IPPROTO_TCP;
	if (ctx->type == SOCK_DGRAM)
		return IPPROTO_UDP;
	if (ctx->protocol == IPPROTO_TCP || ctx->protocol == IPPROTO_UDP)
		return (u8)ctx->protocol;
	return 0;
}

/* Read user_ip/user_port into info, normalizing v4-mapped v6 to v4. */
__always_inline void read_dst(struct bpf_sock_addr *ctx, u8 sock_family,
			      struct dst_info *info)
{
	u16 raw_port = (u16)ctx->user_port;

	__builtin_memset(info->addr, 0, 16);
	info->mapped = 0;
	if (sock_family == 4) {
		__builtin_memcpy(info->addr, &ctx->user_ip4, 4);
		info->family = 4;
	} else {
		__builtin_memcpy(info->addr, ctx->user_ip6, 16);
		if (addr_is_v4_mapped(info->addr)) {
			u8 v4[4];
			__builtin_memcpy(v4, info->addr + 12, 4);
			__builtin_memset(info->addr, 0, 16);
			__builtin_memcpy(info->addr, v4, 4);
			info->family = 4;
			info->mapped = 1;
		} else {
			info->family = 6;
		}
	}
	info->dport = load_be16((const u8 *)&raw_port);
}

/* Write addr (effective family) + port back into the sockaddr ctx. */
__always_inline void write_dst(struct bpf_sock_addr *ctx, u8 sock_family,
			       u8 mapped, const u8 *addr, u16 port_host)
{
	u8 port_b[2];
	u16 raw_port;

	store_be16(port_b, port_host);
	__builtin_memcpy(&raw_port, port_b, 2);
	ctx->user_port = raw_port;
	if (sock_family == 4) {
		ctx->user_ip4 = raw_u32(addr);
	} else if (mapped) {
		static const u8 mapped_word[4] = { 0, 0, 0xff, 0xff };
		ctx->user_ip6[0] = 0;
		ctx->user_ip6[1] = 0;
		ctx->user_ip6[2] = raw_u32(mapped_word);
		ctx->user_ip6[3] = raw_u32(addr);
	} else {
		ctx->user_ip6[0] = raw_u32(addr);
		ctx->user_ip6[1] = raw_u32(addr + 4);
		ctx->user_ip6[2] = raw_u32(addr + 8);
		ctx->user_ip6[3] = raw_u32(addr + 12);
	}
}

__always_inline int addr_unspecified(const struct dst_info *info)
{
	if (info->family == 4)
		return raw_u32(info->addr) == 0;
	return raw_u64(info->addr) == 0 && raw_u64(info->addr + 8) == 0;
}

__always_inline void build_orig_value(struct cgroup_orig_value *oval,
				      const struct dst_info *info, u64 cookie,
				      u32 flags, u64 now_ns)
{
	__builtin_memset(oval, 0, sizeof(*oval));
	oval->family = info->family;
	oval->proto = info->proto;
	store_be16((u8 *)&oval->port, info->dport);
	oval->flags = flags;
	__builtin_memcpy(oval->addr, info->addr, 16);
	oval->cookie = cookie;
	oval->created_ns = now_ns;
}

__always_inline void build_listener_key(struct cgroup_listener_key *lkey,
					const struct meow_control *ctl,
					const struct dst_info *info,
					const u8 *token)
{
	__builtin_memset(lkey, 0, sizeof(*lkey));
	lkey->family = info->family;
	lkey->proto = info->proto;
	store_be16((u8 *)&lkey->listener_port, ctl->listener_port);
	__builtin_memcpy(lkey->token_addr, token, 16);
}

__always_inline void build_flow_key(struct udp_flow_key *fkey, u64 cookie,
				    const struct dst_info *info)
{
	__builtin_memset(fkey, 0, sizeof(*fkey));
	fkey->cookie = cookie;
	fkey->family = info->family;
	fkey->proto = info->proto;
	store_be16((u8 *)&fkey->port, info->dport);
	__builtin_memcpy(fkey->addr, info->addr, 16);
}

/* Record/refresh redirect + peer state for an intercepted UDP flow. */
__always_inline void record_udp_state(const struct meow_control *ctl,
				      const struct dst_info *info, u64 cookie,
				      const u8 *token, u32 orig_flags,
				      u64 now_ns)
{
	struct cgroup_listener_key lkey;
	struct cgroup_orig_value oval;

	build_listener_key(&lkey, ctl, info, token);
	build_orig_value(&oval, info, cookie, orig_flags, now_ns);
	bpf_map_update_elem(&cgroup_udp_redirect, &lkey, &oval, BPF_ANY);
	bpf_map_update_elem(&cgroup_udp_peer, &cookie, &oval, BPF_ANY);
}

/*
 * Allocate a token and record the redirect entry. Retries with a new
 * salt on token collision (max 8). Returns 0 and fills token_out.
 */
__always_inline int alloc_token(const struct meow_control *ctl,
				const struct dst_info *info, u64 cookie,
				u32 orig_flags, u64 now_ns, u8 *token_out)
{
	void *redirect_map = info->proto == IPPROTO_TCP ?
				     &cgroup_tcp_redirect :
				     &cgroup_udp_redirect;
	u32 attempt;

#pragma clang loop unroll(full)
	for (attempt = 0; attempt < 8; attempt++) {
		struct cgroup_listener_key lkey;
		struct cgroup_orig_value oval;
		struct cgroup_orig_value *existing;
		u64 h = HASH_SEED;

		h = hash_u64(h, cookie);
		h = hash_u64(h, raw_u64(info->addr));
		h = hash_u64(h, raw_u64(info->addr + 8));
		h = hash_u64(h, ((u64)info->dport << 32) |
					((u64)info->proto << 24) |
					((u64)info->family << 16) | attempt);
		h = hash_u64(h, (u64)ctl->generation);
		h = hash_finish(h);
		derive_token(ctl, info->family, h, token_out);

		build_listener_key(&lkey, ctl, info, token_out);
		existing = bpf_map_lookup_elem(redirect_map, &lkey);
		if (existing) {
			/* Same socket re-connecting to the same target
			 * reuses its token; anything else is a collision. */
			if (existing->cookie == cookie &&
			    existing->family == info->family &&
			    load_be16((const u8 *)&existing->port) ==
				    info->dport &&
			    raw_u64(existing->addr) == raw_u64(info->addr) &&
			    raw_u64(existing->addr + 8) ==
				    raw_u64(info->addr + 8))
				return 0;
			continue;
		}
		build_orig_value(&oval, info, cookie, orig_flags, now_ns);
		if (bpf_map_update_elem(redirect_map, &lkey, &oval,
					BPF_NOEXIST) == 0)
			return 0;
	}
	return -1;
}

/* Policy decision. Returns 1 to intercept (reason set), 0 to pass. */
__always_inline int decide(const struct meow_control *ctl,
			   const struct dst_info *info, u32 *reason)
{
	*reason = REASON_NORMAL;

	if (addr_is_reserved(info->family, info->addr))
		return 0;
	if ((ctl->flags & FLAG_HOST) &&
	    lpm_lookup_addr(&cgroup_host4, &cgroup_host6, info->family,
			    info->addr))
		return 0;
	if ((ctl->flags & FLAG_FORCE) &&
	    lpm_lookup_addr(&cgroup_force_ipv4, &cgroup_force_ipv6,
			    info->family, info->addr)) {
		*reason = REASON_FORCE;
		return 1;
	}
	if ((ctl->flags & FLAG_FAKEIP) &&
	    addr_in_fakeip(ctl, info->family, info->addr)) {
		*reason = REASON_FAKEIP;
		return 1;
	}
	if (info->dport == 53 && ctl->dns_mode == DNS_HIJACK) {
		*reason = REASON_DNS;
		return 1;
	}
	if (ctl->flags & FLAG_UID_POLICY) {
		struct lpm_key_uid ukey;
		u8 *action;

		ukey.prefixlen = 32;
		ukey.uid = (u32)bpf_get_current_uid_gid();
		action = bpf_map_lookup_elem(&cgroup_uid_policy, &ukey);
		if (action) {
			if (*action == ACTION_BYPASS)
				return 0;
		} else if (ctl->flags & FLAG_UID_DEFAULT_BYPASS) {
			return 0;
		}
	}
	if (info->dport == 53 && ctl->dns_mode == DNS_RESPECT) {
		*reason = REASON_DNS;
		return 1;
	}
	if ((ctl->flags & FLAG_BYPASS_PORT) &&
	    bypass_port_hit(&cgroup_bypass_port, info->proto, info->dport))
		return 0;
	if ((ctl->flags & FLAG_BYPASS_PRIVATE) &&
	    addr_is_private(info->family, info->addr))
		return 0;
	if ((ctl->flags & FLAG_BYPASS_CIDR) &&
	    lpm_lookup_addr(&cgroup_bypass_ipv4, &cgroup_bypass_ipv6,
			    info->family, info->addr))
		return 0;
	return 1;
}

__always_inline int handle_connect_sendmsg(struct bpf_sock_addr *ctx,
					   u8 sock_family, int is_sendmsg)
{
	const struct meow_control *ctl = load_control();
	struct dst_info info;
	u64 cookie, now_ns;
	u32 *self_mark;
	u32 reason = REASON_NORMAL;
	u8 token[16];

	if (!ctl || !ctl->enabled)
		return 1;
	cookie = bpf_get_socket_cookie(ctx);
	self_mark = bpf_map_lookup_elem(&cgroup_socket_bypass, &cookie);
	if (self_mark && (*self_mark & SOCKET_BYPASS_SELF))
		return 1;
	if (ctl->reserved[0] != 0 &&
	    (u32)(bpf_get_current_pid_tgid() >> 32) == ctl->reserved[0])
		return 1;

	info.proto = ctx_proto(ctx);
	if (info.proto == 0)
		return 1;
	read_dst(ctx, sock_family, &info);
	/* Connected UDP sendmsg without an address (already redirected
	 * at connect time, or never intercepted): nothing to rewrite. */
	if (info.dport == 0 || addr_unspecified(&info))
		return 1;
	if (info.family == 4 && !(ctl->flags & FLAG_IPV4))
		return 1;
	if (info.family == 6 && !(ctl->flags & FLAG_IPV6))
		return 1;
	if (info.proto == IPPROTO_TCP && !(ctl->flags & FLAG_TCP))
		return 1;
	if (info.proto == IPPROTO_UDP && !(ctl->flags & FLAG_UDP))
		return 1;

	now_ns = bpf_ktime_get_ns();

	/* UDP flow decision cache: keeps a socket's flows consistent and
	 * avoids re-deciding every datagram. Userspace expires entries
	 * by last_seen_sec + udp_timeout. */
	if (info.proto == IPPROTO_UDP) {
		struct udp_flow_key fkey;
		struct udp_flow_value *fval;

		build_flow_key(&fkey, cookie, &info);
		fval = bpf_map_lookup_elem(&cgroup_udp_flow, &fkey);
		if (fval) {
			u32 now_sec = (u32)(now_ns / 1000000000ull);
			if (fval->last_seen_sec != now_sec)
				fval->last_seen_sec = now_sec;
			if (fval->action == ACTION_BYPASS) {
				stat_inc(&cgroup_stats, STAT_BYPASS);
				return 1;
			}
			if (fval->action == ACTION_INTERCEPT) {
				__builtin_memcpy(token, fval->token_addr, 16);
				record_udp_state(ctl, &info, cookie, token,
						 is_sendmsg ?
							 0 :
							 ORIG_FLAG_CONNECTED_UDP,
						 now_ns);
				write_dst(ctx, sock_family, info.mapped, token,
					  ctl->listener_port);
				stat_inc(&cgroup_stats, STAT_INTERCEPT);
				return 1;
			}
		}
	}

	if (!decide(ctl, &info, &reason)) {
		stat_inc(&cgroup_stats, STAT_BYPASS);
		if (info.proto == IPPROTO_UDP) {
			struct udp_flow_key fkey;
			struct udp_flow_value fval;

			build_flow_key(&fkey, cookie, &info);
			__builtin_memset(&fval, 0, sizeof(fval));
			fval.action = ACTION_BYPASS;
			fval.last_seen_sec = (u32)(now_ns / 1000000000ull);
			bpf_map_update_elem(&cgroup_udp_flow, &fkey, &fval,
					    BPF_ANY);
		}
		return 1;
	}

	if (alloc_token(ctl, &info, cookie,
			(info.proto == IPPROTO_UDP && !is_sendmsg) ?
				ORIG_FLAG_CONNECTED_UDP :
				0,
			now_ns, token) != 0) {
		stat_inc(&cgroup_stats, STAT_TOKEN_FAIL);
		return 1; /* fail open, counted; see README */
	}
	if (info.proto == IPPROTO_UDP) {
		struct udp_flow_key fkey;
		struct udp_flow_value fval;

		record_udp_state(ctl, &info, cookie, token,
				 is_sendmsg ? 0 : ORIG_FLAG_CONNECTED_UDP,
				 now_ns);
		build_flow_key(&fkey, cookie, &info);
		__builtin_memset(&fval, 0, sizeof(fval));
		fval.action = ACTION_INTERCEPT;
		fval.last_seen_sec = (u32)(now_ns / 1000000000ull);
		__builtin_memcpy(fval.token_addr, token, 16);
		bpf_map_update_elem(&cgroup_udp_flow, &fkey, &fval, BPF_ANY);
	}
	write_dst(ctx, sock_family, info.mapped, token, ctl->listener_port);
	stat_inc(&cgroup_stats, STAT_INTERCEPT);
	if (reason == REASON_DNS)
		stat_inc(&cgroup_stats, STAT_DNS_HIJACK);
	if (reason == REASON_FAKEIP)
		stat_inc(&cgroup_stats, STAT_FAKEIP);
	return 1;
}

__always_inline int handle_recvmsg(struct bpf_sock_addr *ctx, u8 sock_family)
{
	const struct meow_control *ctl = load_control();
	struct dst_info info;
	struct cgroup_orig_value *oval = (void *)0;
	u64 cookie;
	u8 orig_addr[16];
	u16 orig_port;
	u8 orig_family;

	if (!ctl || !ctl->enabled)
		return 1;
	info.proto = IPPROTO_UDP;
	read_dst(ctx, sock_family, &info);
	/* Only replies sourced from a token address need restoration. */
	if (!addr_in_token_segment(ctl, info.family, info.addr))
		return 1;

	cookie = bpf_get_socket_cookie(ctx);
	/* Prefer the token-keyed redirect entry: it identifies the exact
	 * flow even when one socket talks to several peers. Fall back to
	 * the per-cookie peer record. */
	{
		struct cgroup_listener_key lkey;
		build_listener_key(&lkey, ctl, &info, info.addr);
		oval = bpf_map_lookup_elem(&cgroup_udp_redirect, &lkey);
	}
	if (!oval)
		oval = bpf_map_lookup_elem(&cgroup_udp_peer, &cookie);
	if (!oval) {
		stat_inc(&cgroup_stats, STAT_EGRESS_MISS);
		return 1;
	}
	__builtin_memcpy(orig_addr, oval->addr, 16);
	orig_port = load_be16((const u8 *)&oval->port);
	orig_family = oval->family;

	/* Refresh the flow cache activity timestamp. */
	{
		struct dst_info peer_info;
		struct udp_flow_key fkey;
		struct udp_flow_value *fval;

		__builtin_memcpy(peer_info.addr, orig_addr, 16);
		peer_info.family = orig_family;
		peer_info.proto = IPPROTO_UDP;
		peer_info.dport = orig_port;
		build_flow_key(&fkey, cookie, &peer_info);
		fval = bpf_map_lookup_elem(&cgroup_udp_flow, &fkey);
		if (fval)
			fval->last_seen_sec =
				(u32)(bpf_ktime_get_ns() / 1000000000ull);
	}

	write_dst(ctx, sock_family,
		  sock_family == 6 && orig_family == 4 ? 1 : info.mapped,
		  orig_addr, orig_port);
	stat_inc(&cgroup_stats, STAT_EGRESS_RESTORE);
	return 1;
}

SEC("cgroup/connect4")
int connect4(struct bpf_sock_addr *ctx)
{
	return handle_connect_sendmsg(ctx, 4, 0);
}

SEC("cgroup/connect6")
int connect6(struct bpf_sock_addr *ctx)
{
	return handle_connect_sendmsg(ctx, 6, 0);
}

SEC("cgroup/sendmsg4")
int sendmsg4(struct bpf_sock_addr *ctx)
{
	return handle_connect_sendmsg(ctx, 4, 1);
}

SEC("cgroup/sendmsg6")
int sendmsg6(struct bpf_sock_addr *ctx)
{
	return handle_connect_sendmsg(ctx, 6, 1);
}

SEC("cgroup/recvmsg4")
int recvmsg4(struct bpf_sock_addr *ctx)
{
	return handle_recvmsg(ctx, 4);
}

SEC("cgroup/recvmsg6")
int recvmsg6(struct bpf_sock_addr *ctx)
{
	return handle_recvmsg(ctx, 6);
}

SEC("cgroup/sock_release")
int sock_release(struct bpf_sock *ctx)
{
	u64 cookie = bpf_get_socket_cookie(ctx);
	struct cgroup_orig_value *peer;

	peer = bpf_map_lookup_elem(&cgroup_udp_peer, &cookie);
	if (peer) {
		struct dst_info info;
		struct udp_flow_key fkey;
		struct udp_flow_value *fval;

		__builtin_memcpy(info.addr, peer->addr, 16);
		info.family = peer->family;
		info.proto = IPPROTO_UDP;
		info.dport = load_be16((const u8 *)&peer->port);
		build_flow_key(&fkey, cookie, &info);
		fval = bpf_map_lookup_elem(&cgroup_udp_flow, &fkey);
		if (fval && fval->action == ACTION_INTERCEPT) {
			struct cgroup_listener_key lkey;
			const struct meow_control *ctl = load_control();

			if (ctl) {
				build_listener_key(&lkey, ctl, &info,
						   fval->token_addr);
				bpf_map_delete_elem(&cgroup_udp_redirect,
						    &lkey);
			}
		}
		bpf_map_delete_elem(&cgroup_udp_flow, &fkey);
	}
	bpf_map_delete_elem(&cgroup_udp_peer, &cookie);
	/* Release means the socket is gone, so its self-bypass mark (if
	 * any) goes too. TCP redirect entries have no cookie index and
	 * are left to LRU eviction / userspace consumption. UDP flows to
	 * peers other than the last-recorded one likewise rely on LRU. */
	bpf_map_delete_elem(&cgroup_socket_bypass, &cookie);
	return 0;
}
