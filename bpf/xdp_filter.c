// SPDX-License-Identifier: GPL-2.0
//
// Bastion XDP filter.
//
// Runs on every packet that ARRIVES on an interface, before the kernel builds
// a socket buffer for it. It does no inspection of its own: it only enforces
// decisions that the userspace engine has written into the maps below.
//
// Every pointer read is preceded by a bounds check against data_end. The
// kernel verifier rejects the program at load time if one is missing.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define MAX_BLOCKS 65536
#define MAX_VLAN_DEPTH 2

// Indexes into the statistics map.
enum stat_index {
	STAT_PASS = 0,
	STAT_DROP_IP,
	STAT_DROP_FLOW,
	STAT_DROP_FRAG,
	STAT_MALFORMED,
	STAT_NON_IP,
	STAT_MAX,
};

// Value stored for every block. expires_ns is a CLOCK_MONOTONIC deadline, the
// same clock bpf_ktime_get_ns() reads. Expiry is enforced here, so a stalled
// engine cannot leave an address blocked for ever.
struct block_val {
	__u64 expires_ns;
	__u64 hits;
};

// One direction of a connection. IPv4 addresses are stored IPv4-mapped
// (::ffff:a.b.c.d) so one map serves both families.
struct flow_key {
	__u8 src[16];
	__u8 dst[16];
	__u16 sport; // network byte order
	__u16 dport; // network byte order
	__u8 proto;
	__u8 pad[3];
};

struct settings {
	__u32 drop_fragments;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_BLOCKS);
	__type(key, __u8[4]);
	__type(value, struct block_val);
} blocked_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_BLOCKS);
	__type(key, __u8[16]);
	__type(value, struct block_val);
} blocked_v6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_BLOCKS);
	__type(key, struct flow_key);
	__type(value, struct block_val);
} blocked_flows SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct settings);
} config SEC(".maps");

struct vlan_header {
	__be16 tci;
	__be16 proto;
};

struct ports {
	__be16 source;
	__be16 dest;
};

static __always_inline void count(__u32 index)
{
	__u64 *value = bpf_map_lookup_elem(&stats, &index);
	if (value)
		*value += 1; // per-CPU map: no atomics needed
}

// Returns 1 if the entry exists and has not expired.
static __always_inline int is_active(struct block_val *val)
{
	if (!val)
		return 0;
	if (bpf_ktime_get_ns() >= val->expires_ns)
		return 0;
	__sync_fetch_and_add(&val->hits, 1);
	return 1;
}

static __always_inline void map_v4(__u8 out[16], const __be32 addr)
{
	__builtin_memset(out, 0, 10);
	out[10] = 0xff;
	out[11] = 0xff;
	__builtin_memcpy(out + 12, &addr, 4);
}

SEC("xdp")
int bastion_filter(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		goto malformed;

	__be16 ethertype = eth->h_proto;
	void *cursor = eth + 1;

	for (int i = 0; i < MAX_VLAN_DEPTH; i++) {
		if (ethertype != bpf_htons(ETH_P_8021Q) &&
		    ethertype != bpf_htons(ETH_P_8021AD))
			break;
		struct vlan_header *vlan = cursor;
		if ((void *)(vlan + 1) > data_end)
			goto malformed;
		ethertype = vlan->proto;
		cursor = vlan + 1;
	}

	struct flow_key key = {};
	int fragment = 0;
	int has_ports = 0;
	void *transport = 0;

	if (ethertype == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = cursor;
		if ((void *)(ip + 1) > data_end)
			goto malformed;
		if (ip->ihl < 5)
			goto malformed;

		__u8 src[4];
		__builtin_memcpy(src, &ip->saddr, 4);
		if (is_active(bpf_map_lookup_elem(&blocked_v4, src))) {
			count(STAT_DROP_IP);
			return XDP_DROP;
		}

		map_v4(key.src, ip->saddr);
		map_v4(key.dst, ip->daddr);
		key.proto = ip->protocol;
		// 0x2000 = "more fragments", 0x1fff = fragment offset.
		fragment = (ip->frag_off & bpf_htons(0x3fff)) != 0;
		// Only the first fragment carries the transport header.
		if ((ip->frag_off & bpf_htons(0x1fff)) == 0) {
			transport = cursor + ip->ihl * 4;
			has_ports = 1;
		}
	} else if (ethertype == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = cursor;
		if ((void *)(ip6 + 1) > data_end)
			goto malformed;

		__u8 src[16];
		__builtin_memcpy(src, &ip6->saddr, 16);
		if (is_active(bpf_map_lookup_elem(&blocked_v6, src))) {
			count(STAT_DROP_IP);
			return XDP_DROP;
		}

		__builtin_memcpy(key.src, &ip6->saddr, 16);
		__builtin_memcpy(key.dst, &ip6->daddr, 16);
		key.proto = ip6->nexthdr;
		// Extension headers are not walked here. Source-address blocks
		// above still apply to such packets; flow blocks do not.
		fragment = ip6->nexthdr == IPPROTO_FRAGMENT;
		transport = ip6 + 1;
		has_ports = 1;
	} else {
		count(STAT_NON_IP);
		return XDP_PASS;
	}

	if (fragment) {
		__u32 zero = 0;
		struct settings *s = bpf_map_lookup_elem(&config, &zero);
		if (s && s->drop_fragments) {
			count(STAT_DROP_FRAG);
			return XDP_DROP;
		}
	}

	if (has_ports &&
	    (key.proto == IPPROTO_TCP || key.proto == IPPROTO_UDP)) {
		struct ports *p = transport;
		if ((void *)(p + 1) > data_end)
			goto malformed;
		key.sport = p->source;
		key.dport = p->dest;
		if (is_active(bpf_map_lookup_elem(&blocked_flows, &key))) {
			count(STAT_DROP_FLOW);
			return XDP_DROP;
		}
	}

	count(STAT_PASS);
	return XDP_PASS;

malformed:
	// Fail open: let the kernel's own stack judge a packet we cannot parse.
	count(STAT_MALFORMED);
	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
