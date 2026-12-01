# Phase 1–4 Technical Specification

## 1. Research Problem & Scope

- **Title:** Image-Scoped Behavioral Profiling and Runtime Drift Detection for Containerized Workloads
- **Core Research Question:** Can a lightweight, deterministic behavioral profiler (tracking process lineage, file access paths, and network destinations) detect Living-off-the-Land (LotL) and novel container attacks that signature-based tools like Falco default rules miss, while maintaining an acceptable false positive rate and low runtime overhead without requiring Kubernetes?
- **Explicit Exclusions:**
  - No custom eBPF kernel driver or Linux kernel modifications (uses Aqua Tracee for container event telemetry).
  - No black-box ML/deep-learning models (uses deterministic $O(1)$ allowlist sets and prefix/CIDR matching for 100% explainability).
  - No blind automated container killing (uses human-in-the-loop *isolate before killing* containment commands).

## 2. Target Testbed Workloads

| Service | Container Name | Image | Expected Baseline Behavior |
|---|---|---|---|
| Web Proxy | `target_nginx` | `nginx:alpine` | Runs `nginx` master/workers; reads `/etc/nginx/*`, writes `/var/log/nginx/*`; connects only to `target_flask` (`172.18.0.0/16:5000`). |
| API Backend | `target_flask` | `testbed-flask_api:latest` | Runs `python3 app.py`; accesses `/app/*` and Python stdlib/site-packages; connects only to `target_postgres` (`172.18.0.0/16:5432`). |
| Database | `target_postgres` | `postgres:16-alpine` | Runs `postgres` processes; heavy read/write under `/var/lib/postgresql/data/*`; zero outbound TCP connections. |

## 3. Normalized Telemetry Schema

Only 3 high-signal Aqua Tracee event categories are ingested (`sched_process_exec`, `security_file_open`, `security_socket_connect`) and normalized into:

```json
{
  "timestamp": "2026-11-23T14:05:12Z",
  "container_id": "a1b2c3d4e5f6",
  "image_name": "nginx:alpine",
  "event_type": "PROCESS_EXEC",
  "pid": 1042,
  "ppid": 1001,
  "process_name": "sh",
  "parent_process": "nginx",
  "executable_path": "/bin/sh",
  "file_path": null,
  "dest_ip": null,
  "dest_port": null,
  "uid": 0
}
```

## 4. Deterministic Drift Rules

| Drift Type | Trigger Condition | Default Severity |
|---|---|---|
| `PROCESS_LINEAGE_DRIFT` | `(parent_process, process_name)` or `(parent_process, process_name, executable_path)` absent from learned profile | `HIGH` |
| `EXECUTABLE_PATH_DRIFT` | Executable runs from `/tmp/`, `/dev/shm/`, `/var/tmp/`, or an unseen path | `CRITICAL` / `HIGH` |
| `SENSITIVE_FILE_DRIFT` | File opened outside learned prefixes (escalated to `HIGH` for `/etc/shadow`, `/etc/passwd`, `/proc/*/environ`, `/root/*`, `/var/run/secrets/*`) | `MEDIUM` / `HIGH` |
| `NETWORK_EGRESS_DRIFT` | Outbound TCP/UDP connection to unseen `(CIDR/IP, port)` (escalated to `CRITICAL` for external public IPs) | `HIGH` / `CRITICAL` |

## 5. Handled Real-World Edge Cases

1. **Incomplete Learning Phase (Profile Convergence):** `ConvergenceStats` tracks new behaviors discovered per fixed event window (`window_size`). Once `stability_windows` consecutive windows yield `0` new behaviors, `converged` flips to `True`.
2. **Dynamic Container IPs:** Private RFC1918 Docker bridge IPs are normalized to `/16` subnets (e.g., `172.18.0.3` -> `172.18.0.0/16`) so container restarts with new IPs do not trigger false alerts, while public IPs stay `/32`.
3. **Volatile Database Paths vs. Sensitive Files:** Dynamic database/log trees (`/var/lib/postgresql/data/...`, `/var/log/nginx/...`) generalize to `prefix/*`, whereas `/etc/shadow`, `/etc/passwd`, `/proc/*/environ`, `/root/*`, and `/tmp/*` are never wildcarded.
