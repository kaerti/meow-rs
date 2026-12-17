# meow-plus eBPF BPF programs (clean-room)

BPF C programs for the `listeners: type: ebpf` inbound, written from
`design/02-ebpf-spec.md` §2 and the loader ABI contract in `abi.h`.
No code or objects were copied from the reference implementation
(GPL); these sources are original and declare `SEC("license") = "GPL"`
because several helpers require a GPL-compatible license.

Self-contained: no libbpf headers. Helpers, `SEC`, ctx layouts and the
legacy map definition are defined in `abi.h`. Maps use the legacy
`struct bpf_map_def {type, key_size, value_size, max_entries,
map_flags}` in `SEC("maps")`, one symbol per map; the loader parses
that section and applies `R_BPF_64_64` relocations against map symbols.
LPM trie maps carry `map_flags = BPF_F_NO_PREALLOC` (required by the
kernel for `BPF_MAP_TYPE_LPM_TRIE`).

## Build

```sh
clang -O2 -g0 -target bpf   -mcpu=v1 -Wall -c shared.bpf.c      -o shared.o
clang -O2 -g0 -target bpf   -mcpu=v1 -Wall -c cgroup.bpf.c      -o cgroup.o
clang -O2 -g0 -target bpf   -mcpu=v1 -Wall -c fakeip_icmp.bpf.c -o fakeip_icmp.o
# big-endian variants: -target bpfeb
```

Verified with clang 23, both `bpf` (bpfel) and `bpfeb`, `-mcpu=v1`.
`shared.bpf.c` emits two "loop not unrolled" warnings (the bounded
token-retry and IPv6 extension-header loops); both loops are bounded
and rely on kernel bounded-loop verification (5.3+).

## Programs

| Object | Section | Symbol | Purpose |
|---|---|---|---|
| shared | `tc` | `ingress` | downstream policy + dst rewrite to token |
| shared | `tc` | `egress` | restore original source on replies |
| cgroup | `cgroup/connect4` | `connect4` | local TCP/UDP connect rewrite |
| cgroup | `cgroup/connect6` | `connect6` | same, incl. v4-mapped normalization |
| cgroup | `cgroup/sendmsg4` | `sendmsg4` | unconnected UDP rewrite |
| cgroup | `cgroup/sendmsg6` | `sendmsg6` | same, incl. v4-mapped |
| cgroup | `cgroup/recvmsg4` | `recvmsg4` | UDP reply source restore |
| cgroup | `cgroup/recvmsg6` | `recvmsg6` | same, incl. v4-mapped |
| cgroup | `cgroup/sock_release` | `sock_release` | per-socket state cleanup |
| fakeip_icmp | `tc` | `fakeip_icmp_reply` | fake-ip ICMP echo reply synthesis |

Note: `ingress` and `egress` share the single `tc` section (per the
ABI contract); the loader must split the section by symbol
(`ingress` at offset 0, `egress` after it) and load each as its own
program. All other programs have one symbol per section.

Return values: TC programs return `TC_ACT_OK` (0) to pass (including
after rewrite) and `TC_ACT_SHOT` (2) when a decided-intercept packet
could not be rewritten; `fakeip_icmp_reply` returns the
`bpf_redirect` result for synthesized replies. cgroup
connect/sendmsg/recvmsg return 1 (allow) in all paths — interception
is done by rewriting, never by denying; token allocation failure
fails open and is counted. `sock_release` returns 0.

## Maps

Sizes/capacities are in the map definitions; key/value layouts are in
`abi.h` (with `_Static_assert` size checks).

shared: `shared_control` (ARRAY 1×96B), `shared_flow_by_original`
(HASH 65536, 44→40), `shared_flow_by_token` (HASH 65536, 40→40),
`shared_bypass_ipv4/ipv6` (LPM 65536), `shared_force_ipv4/ipv6`
(LPM 8192), `shared_include_src4/6`, `shared_exclude_src4/6`
(LPM 4096), `shared_include_mac`, `shared_exclude_mac` (HASH 1024,
6→1), `shared_host4/6` (LPM 4096), `shared_bypass_port` (HASH 4096,
u32 key `(proto<<16)|port_host_order` → u8), `shared_stats`
(PERCPU_ARRAY 8×u64).

cgroup: `cgroup_control` (ARRAY 1×96B; `reserved[0]` = own_tgid),
`cgroup_tcp_redirect`, `cgroup_udp_redirect` (LRU_HASH 65536, 24→40),
`cgroup_udp_flow` (LRU_HASH 65536, 32→32), `cgroup_udp_peer`
(LRU_HASH 65536, cookie→40), `cgroup_socket_bypass` (LRU_HASH 65536,
cookie→u32, bit0 = SELF), `cgroup_uid_policy` (LPM 8192, uid→u8
action 1=intercept/2=bypass), `cgroup_bypass_ipv4/ipv6` (LPM 65536),
`cgroup_force_ipv4/ipv6` (LPM 8192), `cgroup_host4/6` (LPM 4096),
`cgroup_bypass_port` (HASH 4096), `cgroup_stats` (PERCPU_ARRAY 8×u64).

fakeip_icmp: `fakeip_icmp_control` (ARRAY 1×96B, shared_control
layout; only enabled/flags/fakeip fields read), `fakeip_icmp_stats`
(PERCPU_ARRAY 4×u64: 0 reply, 1 pass-not-fakeip, 2 rewrite fail,
3 echo-request seen).

Stats indices (shared/cgroup): 0 intercept, 1 bypass, 2 token_fail,
3 rewrite_fail, 4 egress_restore, 5 egress_miss, 6 dns_hijack,
7 fakeip. DNS/fakeip counters increment only when that reason caused
the intercept (a fake-ip DNS flow counts as fakeip, not dns; cgroup
UDP flow-cache hits count intercept/bypass only).

## ABI conventions the loader must match

- Address fields hold raw network-order bytes in memory; IPv4 in a
  16-byte field occupies the first 4 bytes, rest zero; family is 4/6.
- Port fields in map keys/values hold raw network-order port bytes.
  Exceptions: `control.listener_port` is a host-order port number,
  and `bypass_port` keys embed the host-order port.
- IPv6 token prefix is a /64 (first 8 bytes of `token_v6_prefix`);
  the low 64 bits are filled from the flow hash. The IPv4 token
  segment must have host bits (`token_v4_mask` != /32) or every flow
  derives the same token and allocation fails after 8 retries.
- Policy flags mean "configured/non-empty": `FLAG_HOST`,
  `FLAG_FORCE`, `FLAG_BYPASS_CIDR`, `FLAG_BYPASS_PORT`,
  `FLAG_FAKEIP`, `FLAG_INCLUDE_SRC/MAC`, `FLAG_EXCLUDE_SRC/MAC`,
  `FLAG_UID_POLICY`. Clear flag = map lookup skipped entirely. There
  is one flag per policy for both families, so e.g. include-source
  configured only for IPv4 still makes IPv6 clients need a MAC hit
  (or they pass); populate both families or accept that.
- `cgroup_control.reserved[0]` = own_tgid (loader pid, 0 disables):
  connect/sendmsg pass any socket from that thread group, in addition
  to the per-cookie SELF mark in `cgroup_socket_bypass`.
- v4-mapped IPv6 destinations are normalized: effective family 4 in
  all map keys/values, token from the IPv4 segment, written back as
  `::ffff:token`. The listener side must look up family 4 for such
  connections.
- `udp_flow` key port is network-order bytes; value `last_seen_sec`
  is ktime seconds. Userspace expires flows by `udp_timeout`.
- `generation` is stored in flow/redirect values and mixed into the
  token hash; it is not a validity check. Existing shared flows keep
  their token across a generation bump.

## Decision order implemented

shared ingress: parse (Ethernet + ≤2 VLAN tags, IPv4/IPv6 + ≤4 ext
headers) → non-IP/non-TCP-UDP/fragment pass → DHCP (67/68, 546/547)
and reserved dst (0/8, 127/8, 224/4+, ::/128, ::1, ff00::/8) pass →
family/proto disabled pass → already-token dst pass → host pass →
force/fakeip intercept → DNS hijack (53) intercept → source policy
(exclude MAC/CIDR pass; include non-empty needs MAC or CIDR hit) →
DNS respect (53) intercept → bypass port → private → bypass CIDR →
intercept. Token reuse via `shared_flow_by_original` (last-seen
throttled to 1s), else derive with ≤8 salt retries claiming
`shared_flow_by_token` with `BPF_NOEXIST`. Rewrite dst addr/port with
`bpf_l3/l4_csum_replace` (pseudo-header + IPv6 + mangled-0 flags;
IPv4 UDP zero checksum preserved) and `bpf_skb_store_bytes`.
Egress restores src addr/port when src is in the token segment and
src port == listener port, keyed by token + client addr/port.

cgroup connect/sendmsg: disabled pass → cookie SELF pass → own_tgid
pass → proto from socket type (fallback protocol field) → unspecified
dst pass (connected-UDP sendmsg) → family/proto disabled pass → UDP
flow cache → reserved/host pass → force/fakeip intercept → DNS
hijack intercept → UID policy (bypass action or default-bypass
passes; intercept action only makes the flow eligible) → DNS respect
intercept → bypass port → private → bypass CIDR → intercept. Token
derived from cookie + original dst, ≤8 retries against the redirect
map; UDP also records `udp_peer` and `udp_flow`. recvmsg restores
source for token-segment sources, preferring the token-keyed
`udp_redirect` entry (exact flow for multi-peer sockets) and falling
back to `udp_peer` by cookie. sock_release deletes the recorded
peer's flow/redirect entries plus `udp_peer` and `socket_bypass` for
the cookie.

fakeip_icmp: ICMP/ICMPv6 echo request (code 0, unfragmented, no IPv6
ext headers) to the fake-ip segment → swap MAC/IP, type to reply,
fix ICMP checksum (IP/pseudo-header sums are swap-invariant),
`bpf_redirect` out the ingress interface. Everything else passes.

## Known verifier / behavior risks

- Not verifier-tested here (loader owner runs load tests). Stack use
  by disassembly: shared ≤336B, cgroup ≤288B, fakeip_icmp ≤96B of
  512B. Program sizes (bpfel): shared ingress ~33KB, egress ~5.6KB;
  cgroup connect/sendmsg 12–18.5KB each. Instruction count is well
  under the 1M limit, but verifier complexity on old kernels (5.4
  class) is the main unknown — the many inlined LPM lookups and the
  bounded retry loop are the hot spots. If a kernel rejects it, the
  first lever is splitting decision paths (e.g. per-protocol program
  variants) or a per-CPU scratch map; neither is in the current ABI.
- Direct packet access after `bpf_skb_pull_data(256)`: headers beyond
  the pulled linear part (deep VLAN + ext-header chains) fail bounds
  checks and pass unproxied. `__builtin_memcpy` from packet pointers
  generates wide, possibly unaligned loads; verifier range proofs
  rely on the preceding `data_end` checks.
- `bpf_l4_csum_replace` flag combination (`BPF_F_PSEUDO_HDR |
  BPF_F_IPV6 | BPF_F_MARK_MANGLED_0` for UDPv6 address words) needs
  on-device checksum validation, especially IPv6 UDP and
  CHECKSUM_COMPLETE offload paths.
- cgroup ctx writes assume the standard `bpf_sock_addr` contract:
  `user_port` is the be16 port zero-extended into u32, `user_ip6`
  writable in 4-byte chunks, `get_socket_cookie` valid on sockaddr
  and sock ctx. `ctx->type` is trusted for TCP/UDP classification.
- Token collision handling is probabilistic: 8 salt retries, then
  fail-open (counted in `token_fail`). Shared flow maps are plain
  HASH (not LRU): a full map makes new-flow insertion fail the same
  way; userspace sweep by `last_seen_ns`/`generation` is required.
  cgroup state maps are LRU, so entries can vanish under pressure —
  recvmsg then counts `egress_miss` and leaves the token source
  unrestored.
- cgroup UDP flow cache is consulted before policy: a cached
  decision survives policy changes until userspace expiry
  (`last_seen_sec + udp_timeout`). Multi-peer UDP: `udp_peer` holds
  only the last peer per socket (recvmsg prefers the token-keyed
  redirect entry; sock_release only cleans the recorded peer's flow,
  other flows rely on LRU). TCP redirect entries have no cookie
  index and are left to LRU/userspace consumption on close.
- Shared egress restore does not verify the reply's destination MAC
  or interface beyond the flow key (token + client addr/port); the
  stored `src_mac` is recorded for userspace but not rewritten.
- fakeip_icmp does not handle IPv6 extension headers, raw-IP (no
  Ethernet) links, or ICMP errors; echo requests in those forms pass.
