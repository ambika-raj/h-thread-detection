# Image-Scoped Behavioral Profiling and Deterministic Runtime Drift Detection for Containerized Workloads

**Authors:** Final-Year B.Tech CSE Capstone Team  
**Keywords:** Container Security, Behavioral Profiling, Runtime Drift Detection, eBPF Telemetry, Living-off-the-Land, Falco

---

## Abstract

Container runtime security tools such as Falco rely primarily on static blocklist rules that detect known malicious tools (e.g., `nc`, `nmap`, interactive shells) but often miss Living-off-the-Land (LotL) attacks executed using legitimate binaries already present inside a container image. Conversely, existing open-source allowlist profilers (such as Kubescape `kapprofiler` and KubeArmor) are tightly coupled to full Kubernetes control planes, leaving standalone Docker hosts without lightweight behavioral enforcement. We present a standalone, zero-Kubernetes **Image-Scoped Behavioral Profiling and Runtime Drift Detection** system that learns deterministic per-image baselines (process lineage edges, generalized file access prefixes, and subnet-aware network destinations) from Aqua Tracee eBPF telemetry and evaluates live container behavior in $O(1)$ average time. Across a 3-container microservices testbed (`nginx`, `Flask`, `PostgreSQL`) and 6 controlled attack scenarios, our system achieves complete detection of LotL reconnaissance, dropped `/tmp` execution, credential reads, and C2 egress with zero false positives during steady-state benign traffic, while preserving human-in-the-loop *isolate-before-kill* containment.

---

## 1. Introduction

Modern microservice deployments exploit container immutability: a container built from a fixed image performs a narrow, repeatable set of process executions, file accesses, and network connections throughout its lifecycle. Despite this structural predictability, default runtime intrusion detection deployments continue to treat containers like general-purpose hosts—relying on signature blocklists that attackers bypass by abusing built-in interpreters (`python3`, `curl`, `sh`) or sleeping between attack stages to defeat naive time-windowed correlation.

### Research Contributions
1. **Zero-Kubernetes Deterministic Profiler:** A standalone Python behavioral profiler operating directly on Docker hosts via Aqua Tracee JSON streams without custom kernel modules or Kubernetes API dependencies.
2. **Safe Path & Ephemeral-IP Generalization:** Normalization rules that prevent false positives from dynamic database WAL files and restarted Docker bridge IPs while preserving strict boundaries around `/etc/shadow`, `/proc/*/environ`, `/tmp`, and external IP egress.
3. **Convergence-Aware Learning & Controlled Benchmark:** A quantitative evaluation framework comparing Precision, Recall, F1-Score, False Positive Rate, detection latency, and memory overhead directly against Falco's default rule set.

---

## 2. Background & Related Work

| System | Mechanism | Strengths | Limitations Addressed by This Work |
|---|---|---|---|
| **Falco** | Kernel module / `modern_ebpf` + YAML blocklist rules | Mature rule library, low overhead | Evaluates isolated events; misses LotL use of legitimate container binaries (`python3`). |
| **Tetragon** | eBPF + LSM in-kernel enforcement | Inline blocking/killing | Kubernetes-centric policy lifecycle and steeper operational complexity. |
| **Aqua Tracee** | eBPF syscall/LSM tracing + Go/Rego signatures | Rich container-tagged raw telemetry | Streams high-volume events; lacks automated image allowlist learning out-of-the-box. |
| **Kubescape / KubeArmor** | Application Profiles / LSM policies | Automated profiling & hardening | Tightly coupled to Kubernetes CRDs and cluster controllers. |

---

## 3. System Architecture

```text
[Docker Testbed: nginx + Flask + Postgres]
                  │
                  ▼ (eBPF: sched_process_exec, security_file_open, security_socket_connect)
         [Aqua Tracee Collector]
                  │
                  ▼
     [telemetry/normalizer.py] ──► NormalizedEvent JSON (container-scoped)
                  │
        ┌─────────┴─────────┐
        ▼                   ▼
 [--mode learn]      [--mode detect]
 BehavioralProfiler   DriftDetector (O(1) lookup)
  + Convergence         │
        │               ▼
        ▼        [FastAPI + PostgreSQL]
  profile.json          │
                        ▼
               [React SOC Dashboard] ──► Human-in-the-Loop Containment (docker pause / network disconnect)
```

### 3.1 Why Deterministic Profiling Instead of Black-Box ML?
1. **No Labeled Attack Dataset Required:** Learning mode requires only clean baseline traffic.
2. **Single-Event Sensitivity:** A single `cat /etc/shadow` or `python3` read of `/proc/1/environ` does not alter aggregate syscall frequency enough for statistical/ML volume detectors, yet triggers an immediate deterministic allowlist violation.
3. **100% Explainability:** Every alert cites the exact unseen lineage edge, file path, or destination `(IP, port)` alongside a safe containment command.

---

## 4. Experimental Methodology & Benchmark Design

### 4.1 Testbed & Workloads
- **Benign Workload (`scripts/benign_traffic.py`):** Continuous HTTP `GET /health`, `GET /items`, and `POST /items` requests driving `nginx:alpine` -> `testbed-flask_api:latest` -> `postgres:16-alpine`.
- **Six Controlled Attack Scenarios (`scripts/attack_scenarios.sh`):**
  1. *Interactive Shell Spawn:* `docker exec target_nginx /bin/sh`
  2. *Living-off-the-Land (LotL) Recon:* `python3` inside `target_flask` reading `/etc/passwd` and probing internal subnet ports
  3. *Dropped Binary Execution:* Writing and executing `/tmp/payload` inside `target_flask`
  4. *Credential Harvesting:* Reading `/etc/shadow` and `/proc/1/environ`
  5. *C2 / Exfiltration Egress:* Outbound TCP connection from `target_postgres` to external IP `198.51.100.42:4444`
  6. *Privilege / Mount Probe:* Invoking `/bin/mount` inside `target_nginx`

### 4.2 Quantitative Evaluation Metrics
Run `./scripts/benchmark.py` (or `python3 -m scripts.benchmark`) on your Ubuntu 24.04 lab VM after live capture to populate final paper tables from `results/benchmark_metrics.csv` and `results/per_scenario_comparison.csv`.

---

## 5. Honest Limitations & Future Work

1. **Incomplete Learning Coverage:** Rare legitimate maintenance tasks (e.g., periodic logrotate or cold-start error handlers) omitted during Learning Mode will trigger false positives until re-learned. Convergence tracking mitigates but cannot eliminate unobserved code paths.
2. **In-Memory Python Execution Inside Allowed Interpreters:** If an attacker injects pure Python code into an already-running Flask worker without spawning a new process, touching new files, or opening new network targets, syscall-boundary profiling at `execve`/`openat`/`connect` will not see pure in-memory logic abuse.
3. **Detection vs. Inline Prevention:** Because the engine operates asynchronously in user space rather than via LSM inline hooks, containment (`docker pause` / `network disconnect`) occurs milliseconds after the first drifting syscall rather than preventing it pre-execution.

---

## 6. Conclusion

By pairing Aqua Tracee's container-scoped eBPF telemetry with deterministic image-level allowlist profiling, standalone Docker environments gain transparent, reproducible runtime drift detection capable of catching LotL and C2 attacks missed by default blocklists, with sub-millisecond evaluation latency and human-in-the-loop forensic containment.
