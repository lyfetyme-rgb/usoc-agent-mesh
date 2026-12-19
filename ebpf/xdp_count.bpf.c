// Observe-only XDP program: counts IPv4 packets per source address. Always XDP_PASS (never drops).
// Build: clang -O2 -g -target bpf -c xdp_count.bpf.c -o xdp_count.bpf.o   (needs libbpf headers)
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, __u64);
} src_counts SEC(".maps");

SEC("xdp")
int usoc_count(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > end || eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > end)
        return XDP_PASS;
    __u32 k = ip->saddr;
    __u64 *v = bpf_map_lookup_elem(&src_counts, &k);
    if (v) {
        (*v)++;
    } else {
        __u64 one = 1;
        bpf_map_update_elem(&src_counts, &k, &one, BPF_ANY);
    }
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
