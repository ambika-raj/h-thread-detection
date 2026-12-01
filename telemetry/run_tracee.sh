#!/usr/bin/env bash
set -euo pipefail

# Aqua Tracee container-only eBPF telemetry collector
# Captures only the 3 high-signal event categories required by the Phase 1 spec:
#   - sched_process_exec (process lineage & executable path)
#   - security_file_open (file access paths)
#   - security_socket_connect (outbound TCP/UDP network connections)

OUT_FILE="${1:-./telemetry/logs/tracee.jsonl}"
mkdir -p "$(dirname "$OUT_FILE")"

echo "[telemetry] Starting Aqua Tracee (container-scoped eBPF stream)..." >&2
echo "[telemetry] Output file: $OUT_FILE" >&2

exec docker run --name tracee_collector --rm \
  --pid=host \
  --cgroupns=host \
  --privileged \
  -v /etc/os-release:/etc/os-release-host:ro \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v /lib/modules:/lib/modules:ro \
  -v /usr/src:/usr/src:ro \
  -v /tmp/tracee:/tmp/tracee \
  aquasec/tracee:latest \
  --output json \
  --output option:parse-arguments \
  --scope container \
  --events sched_process_exec,security_file_open,security_socket_connect \
  | tee "$OUT_FILE"
