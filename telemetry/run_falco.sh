#!/usr/bin/env bash
set -euo pipefail

# Falco baseline collector (Modern eBPF + JSON alert logging)
# Runs alongside Aqua Tracee during Phase 5 benchmarking.

LOG_DIR="${1:-$(pwd)/telemetry/logs}"
mkdir -p "$LOG_DIR"

echo "[telemetry] Starting Falco baseline (engine.kind=modern_ebpf)..." >&2
echo "[telemetry] Alerts output: $LOG_DIR/falco-alerts.jsonl" >&2

exec docker run --name falco_baseline --rm \
  --privileged \
  -v /var/run/docker.sock:/host/var/run/docker.sock:ro \
  -v /proc:/host/proc:ro \
  -v /sys/kernel/tracing:/sys/kernel/tracing:ro \
  -v "$(pwd)/telemetry/falco.yaml:/etc/falco/falco.yaml:ro" \
  -v "$LOG_DIR:/var/log/falco" \
  falcosecurity/falco:0.40.0 \
  falco -c /etc/falco/falco.yaml
