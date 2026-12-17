/*
 * meow-plus eBPF inbound, fake-ip ICMP echo responder.
 *
 * TC ingress: an ICMP / ICMPv6 Echo Request addressed to the fake-ip
 * segment is turned into an Echo Reply in place (MAC and IP addresses
 * swapped, type flipped, checksum fixed) and redirected back out the
 * ingress interface. Everything else passes untouched. This only
 * proves the address is a fake-ip; it does not test connectivity.
 *
 * Clean-room implementation from design/02-ebpf-spec.md sections
 * 2.1/3.5. The control map reuses the shared_control layout; only
 * enabled, flags (FLAG_FAKEIP / FLAG_IPV4 / FLAG_IPV6) and the fakeip
 * prefix/mask fields are read.
 */
#include "abi.h"

char _license[] SEC("license") = "GPL";

DEFINE_MAP(fakeip_icmp_control, BPF_MAP_TYPE_ARRAY, 4,
	   sizeof(struct meow_control), 1, 0);
DEFINE_MAP(fakeip_icmp_stats, BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8,
	   ICMP_STAT_COUNT, 0);

SEC("tc")
int fakeip_icmp_reply(struct __sk_buff *skb)
{
	u32 zero = 0;
	const struct meow_control *ctl =
		bpf_map_lookup_elem(&fakeip_icmp_control, &zero);
	u8 *data, *data_end;
	u32 off = 14, l4off;
	u16 ethertype;
	u8 family, proto;
	u8 src[16], dst[16];
	u8 mac[12];
	u32 i;

	if (!ctl || !ctl->enabled || !(ctl->flags & FLAG_FAKEIP))
		return TC_ACT_OK;
	bpf_skb_pull_data(skb, skb->len < 256 ? skb->len : 256);
	data = (u8 *)(long)skb->data;
	data_end = (u8 *)(long)skb->data_end;
	if (data + 14 > data_end)
		return TC_ACT_OK;
	ethertype = load_be16(data + 12);
#pragma clang loop unroll(full)
	for (i = 0; i < 2; i++) {
		if (ethertype != ETH_P_VLAN && ethertype != ETH_P_QINQ)
			break;
		if (data + off + 4 > data_end)
			return TC_ACT_OK;
		ethertype = load_be16(data + off + 2);
		off += 4;
	}

	__builtin_memset(src, 0, 16);
	__builtin_memset(dst, 0, 16);
	if (ethertype == ETH_P_IP) {
		u32 ihl;
		u16 frag;

		if (!(ctl->flags & FLAG_IPV4))
			return TC_ACT_OK;
		if (data + off + 20 > data_end || (data[off] >> 4) != 4)
			return TC_ACT_OK;
		ihl = (u32)(data[off] & 0x0f) * 4;
		if (ihl < 20 || data + off + ihl > data_end)
			return TC_ACT_OK;
		frag = load_be16(data + off + 6);
		if (frag & 0x3fff)
			return TC_ACT_OK; /* fragmented: pass */
		family = 4;
		proto = data[off + 9];
		__builtin_memcpy(src, data + off + 12, 4);
		__builtin_memcpy(dst, data + off + 16, 4);
		l4off = off + ihl;
	} else if (ethertype == ETH_P_IPV6) {
		if (!(ctl->flags & FLAG_IPV6))
			return TC_ACT_OK;
		if (data + off + 40 > data_end || (data[off] >> 4) != 6)
			return TC_ACT_OK;
		family = 6;
		/* Extension headers before ICMPv6 are not handled; such
		 * packets pass (echo requests normally have none). */
		proto = data[off + 6];
		__builtin_memcpy(src, data + off + 8, 16);
		__builtin_memcpy(dst, data + off + 24, 16);
		l4off = off + 40;
	} else {
		return TC_ACT_OK;
	}

	if (family == 4 && proto != IPPROTO_ICMP)
		return TC_ACT_OK;
	if (family == 6 && proto != IPPROTO_ICMPV6)
		return TC_ACT_OK;
	if (data + l4off + 8 > data_end)
		return TC_ACT_OK;
	/* Echo Request, code 0. */
	if (data[l4off + 1] != 0)
		return TC_ACT_OK;
	if (family == 4 && data[l4off] != 8)
		return TC_ACT_OK;
	if (family == 6 && data[l4off] != 128)
		return TC_ACT_OK;
	stat_inc(&fakeip_icmp_stats, ICMP_STAT_SEEN);
	if (!addr_in_fakeip(ctl, family, dst)) {
		stat_inc(&fakeip_icmp_stats, ICMP_STAT_PASS);
		return TC_ACT_OK;
	}

	/* Swap MAC addresses. */
	__builtin_memcpy(mac, data, 12);
	{
		u8 swapped[12];
		__builtin_memcpy(swapped, mac + 6, 6);
		__builtin_memcpy(swapped + 6, mac, 6);
		if (bpf_skb_store_bytes(skb, 0, swapped, 12, 0) != 0)
			goto fail;
	}
	/* Swap IP addresses. The IPv4 header checksum and the ICMPv6
	 * pseudo-header checksum are sums over src+dst, so swapping
	 * leaves both unchanged. */
	if (family == 4) {
		if (bpf_skb_store_bytes(skb, off + 12, dst, 4, 0) != 0)
			goto fail;
		if (bpf_skb_store_bytes(skb, off + 16, src, 4, 0) != 0)
			goto fail;
	} else {
		if (bpf_skb_store_bytes(skb, off + 8, dst, 16, 0) != 0)
			goto fail;
		if (bpf_skb_store_bytes(skb, off + 24, src, 16, 0) != 0)
			goto fail;
	}
	/* Type: Echo Request -> Echo Reply; fix the ICMP checksum for
	 * the changed type/code word. */
	{
		u8 old_word[2], new_word[2];
		old_word[0] = data[l4off];
		old_word[1] = 0;
		new_word[0] = family == 4 ? 0 : 129;
		new_word[1] = 0;
		if (bpf_l4_csum_replace(skb, l4off + 2, raw_u16(old_word),
					raw_u16(new_word), 2) != 0)
			goto fail;
		if (bpf_skb_store_bytes(skb, l4off, new_word, 1, 0) != 0)
			goto fail;
	}
	stat_inc(&fakeip_icmp_stats, ICMP_STAT_REPLY);
	/* Send it back out the interface it arrived on (egress). */
	return (int)bpf_redirect(
		skb->ingress_ifindex ? skb->ingress_ifindex : skb->ifindex,
		0);

fail:
	stat_inc(&fakeip_icmp_stats, ICMP_STAT_FAIL);
	return TC_ACT_SHOT;
}
