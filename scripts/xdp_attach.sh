#!/usr/bin/env bash
# Usage: sudo scripts/xdp_attach.sh eth0 [detach]   (test on a lab NIC first; generic mode = safest)
set -euo pipefail
IF="${1:?interface}"; OBJ="ebpf/xdp_count.bpf.o"
if [[ "${2:-}" == "detach" ]]; then ip link set dev "$IF" xdpgeneric off; exit 0; fi
clang -O2 -g -target bpf -c ebpf/xdp_count.bpf.c -o "$OBJ"
ip link set dev "$IF" xdpgeneric obj "$OBJ" sec xdp
bpftool map dump name src_counts   # feed this into usoc.acie.telemetry via a poller
