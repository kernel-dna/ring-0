#!/usr/bin/env bash
# Local draft: run Stage 6 collector in eBPF mode for a short window.
# Does NOT switch the systemd unit (audit stays default).
#
# Prereqs:
#   sudo systemd-tmpfiles --create /etc/tmpfiles.d/kernel-ai.conf
#   sudo systemctl start kernel-ai-ml   # binds ml-syscall.sock as www-data
#   bpftrace installed
#
# Usage:
#   sudo ./deploy/ebpf/run_ebpf_draft.sh          # 20s smoke
#   sudo KERNEL_AI_ML_EBPF_SECONDS=60 ./deploy/ebpf/run_ebpf_draft.sh

set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

if [[ ! -S /run/kernel-ai/ml-syscall.sock ]]; then
  echo "missing /run/kernel-ai/ml-syscall.sock — start kernel-ai-ml first" >&2
  exit 1
fi

export KERNEL_AI_ML_SEQ_COLLECTOR_MODE=ebpf
export KERNEL_AI_ML_SEQ_SOCKET="${KERNEL_AI_ML_SEQ_SOCKET:-/run/kernel-ai/ml-syscall.sock}"
export KERNEL_AI_ML_EBPF_SECONDS="${KERNEL_AI_ML_EBPF_SECONDS:-20}"

exec "$ROOT/venv/bin/python" "$ROOT/deploy/ebpf/syscall_stream_collector.py"
