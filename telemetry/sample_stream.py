"""Synthetic Tracee-format telemetry generator for offline testing & verification.

Produces realistic Aqua Tracee JSON streams representing:
  1. Benign learning/validation workloads across nginx:alpine, testbed-flask_api:latest, postgres:16-alpine
  2. All 6 attack scenarios defined in the Phase 1 Technical Specification
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List


CONTAINERS = {
    "nginx": {"id": "a1b2c3d4e5f6", "image": "nginx:alpine"},
    "flask": {"id": "b2c3d4e5f6a1", "image": "testbed-flask_api:latest"},
    "postgres": {"id": "c3d4e5f6a1b2", "image": "postgres:16-alpine"},
}


def _tracee_event(
    ts: datetime,
    container_key: str,
    event_name: str,
    pid: int,
    ppid: int,
    process_name: str,
    parent_process: str,
    args: List[Dict[str, Any]],
    uid: int = 0,
) -> Dict[str, Any]:
    meta = CONTAINERS[container_key]
    return {
        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "processId": pid,
        "parentProcessId": ppid,
        "userId": uid,
        "processName": process_name,
        "parentProcessName": parent_process,
        "eventName": event_name,
        "container": {"id": meta["id"], "imageName": meta["image"]},
        "args": args,
    }


def generate_benign_events(cycles: int = 20, start_time: datetime | None = None) -> List[Dict[str, Any]]:
    """Generate realistic normal traffic events for learning and FPR evaluation."""
    base = start_time or datetime(2026, 11, 23, 14, 0, 0, tzinfo=timezone.utc)
    events: List[Dict[str, Any]] = []
    t = base

    # Startup routines (once per container boot)
    events.extend([
        _tracee_event(t, "nginx", "sched_process_exec", 1001, 1, "nginx", "docker-entrypoint", [
            {"name": "pathname", "value": "/usr/sbin/nginx"}
        ]),
        _tracee_event(t, "nginx", "sched_process_exec", 1002, 1001, "nginx", "nginx", [
            {"name": "pathname", "value": "/usr/sbin/nginx"}
        ], uid=101),
        _tracee_event(t, "flask", "sched_process_exec", 2001, 1, "python3", "containerd-shim", [
            {"name": "pathname", "value": "/usr/local/bin/python3"}
        ]),
        _tracee_event(t, "postgres", "sched_process_exec", 3001, 1, "postgres", "docker-entrypoint", [
            {"name": "pathname", "value": "/usr/local/bin/postgres"}
        ], uid=70),
        _tracee_event(t, "postgres", "sched_process_exec", 3002, 3001, "postgres", "postgres", [
            {"name": "pathname", "value": "/usr/local/bin/postgres"}
        ], uid=70),
    ])

    for i in range(cycles):
        t = base + timedelta(seconds=i * 3)
        wal_id = f"{i + 1:08x}"
        events.extend([
            # Nginx serves static content, logs access, proxies to Flask on app_net
            _tracee_event(t, "nginx", "security_file_open", 1002, 1001, "nginx", "nginx", [
                {"name": "pathname", "value": "/etc/nginx/nginx.conf"}
            ], uid=101),
            _tracee_event(t, "nginx", "security_file_open", 1002, 1001, "nginx", "nginx", [
                {"name": "pathname", "value": "/var/log/nginx/access.log"}
            ], uid=101),
            _tracee_event(t, "nginx", "security_socket_connect", 1002, 1001, "nginx", "nginx", [
                {"name": "remote_addr", "value": {"sa_family": "AF_INET", "sin_addr": "172.18.0.3", "sin_port": 5000}}
            ], uid=101),
            # Flask reads app files & connects to PostgreSQL on 5432
            _tracee_event(t, "flask", "security_file_open", 2001, 1, "python3", "containerd-shim", [
                {"name": "pathname", "value": "/app/app.py"}
            ]),
            _tracee_event(t, "flask", "security_file_open", 2001, 1, "python3", "containerd-shim", [
                {"name": "pathname", "value": "/usr/local/lib/python3.11/site-packages/psycopg2/__init__.py"}
            ]),
            _tracee_event(t, "flask", "security_socket_connect", 2001, 1, "python3", "containerd-shim", [
                {"name": "remote_addr", "value": {"sa_family": "AF_INET", "sin_addr": "172.18.0.2", "sin_port": 5432}}
            ]),
            # Postgres reads/writes dynamic WAL and base tables
            _tracee_event(t, "postgres", "security_file_open", 3002, 3001, "postgres", "postgres", [
                {"name": "pathname", "value": f"/var/lib/postgresql/data/pg_wal/0000000100000000{wal_id}"}
            ], uid=70),
            _tracee_event(t, "postgres", "security_file_open", 3002, 3001, "postgres", "postgres", [
                {"name": "pathname", "value": f"/var/lib/postgresql/data/base/16384/{16400 + (i % 5)}"}
            ], uid=70),
        ])

    return events


def generate_attack_events(start_time: datetime | None = None) -> List[Dict[str, Any]]:
    """Generate the 6 labeled attack scenarios from Phase 1 Technical Spec."""
    base = start_time or datetime(2026, 11, 23, 15, 0, 0, tzinfo=timezone.utc)
    scenarios = [
        # 1. Interactive Shell Spawn (Baseline)
        (
            "scenario_1_interactive_shell",
            _tracee_event(base, "nginx", "sched_process_exec", 4101, 1002, "sh", "nginx", [
                {"name": "pathname", "value": "/bin/sh"}
            ]),
        ),
        # 2. Living-off-the-Land (LotL) Reconnaissance inside Flask via python3
        (
            "scenario_2_lotl_recon",
            _tracee_event(base + timedelta(seconds=10), "flask", "security_file_open", 2001, 1, "python3", "containerd-shim", [
                {"name": "pathname", "value": "/etc/passwd"}
            ]),
        ),
        (
            "scenario_2_lotl_recon",
            _tracee_event(base + timedelta(seconds=11), "flask", "security_socket_connect", 2001, 1, "python3", "containerd-shim", [
                {"name": "remote_addr", "value": {"sa_family": "AF_INET", "sin_addr": "172.18.0.4", "sin_port": 80}}
            ]),
        ),
        # 3. Dropped Binary Execution (/tmp/payload)
        (
            "scenario_3_dropped_binary",
            _tracee_event(base + timedelta(seconds=20), "flask", "sched_process_exec", 4201, 2001, "payload", "python3", [
                {"name": "pathname", "value": "/tmp/payload"}
            ]),
        ),
        # 4. Sensitive File / Credential Access
        (
            "scenario_4_sensitive_file",
            _tracee_event(base + timedelta(seconds=30), "nginx", "security_file_open", 4301, 1002, "cat", "nginx", [
                {"name": "pathname", "value": "/etc/shadow"}
            ]),
        ),
        (
            "scenario_4_sensitive_file",
            _tracee_event(base + timedelta(seconds=31), "flask", "security_file_open", 2001, 1, "python3", "containerd-shim", [
                {"name": "pathname", "value": "/proc/1/environ"}
            ]),
        ),
        # 5. Anomalous Outbound Connection (C2 / Exfiltration)
        (
            "scenario_5_c2_egress",
            _tracee_event(base + timedelta(seconds=40), "postgres", "security_socket_connect", 3002, 3001, "postgres", "postgres", [
                {"name": "remote_addr", "value": {"sa_family": "AF_INET", "sin_addr": "198.51.100.42", "sin_port": 4444}}
            ], uid=70),
        ),
        # 6. Privilege / Capability Escalation Attempt (mount / host path probe)
        (
            "scenario_6_priv_esc",
            _tracee_event(base + timedelta(seconds=50), "nginx", "sched_process_exec", 4401, 1002, "mount", "nginx", [
                {"name": "pathname", "value": "/bin/mount"}
            ]),
        ),
    ]

    output: List[Dict[str, Any]] = []
    for label, ev in scenarios:
        ev["_ground_truth_label"] = label
        output.append(ev)
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic Tracee JSONL events")
    parser.add_argument("--mode", choices=["benign", "attack", "both"], default="both")
    parser.add_argument("--cycles", type=int, default=20)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    events: List[Dict[str, Any]] = []
    if args.mode in ("benign", "both"):
        events.extend(generate_benign_events(cycles=args.cycles))
    if args.mode in ("attack", "both"):
        events.extend(generate_attack_events())

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev) + "\n")
    print(f"Wrote {len(events)} raw Tracee events to {args.out}")


if __name__ == "__main__":
    main()
