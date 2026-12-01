"""Falco alert parser & default-rule baseline evaluator.

Supports two modes:
  1. Parsing actual JSONL output produced by `falco -c telemetry/falco.yaml` on Ubuntu.
  2. Deterministic default-rule baseline evaluation on NormalizedEvents for
     reproducible offline benchmarking when Falco eBPF is not attached.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from engine.models import NormalizedEvent


# Representative subset of Falco default rules (falco_rules.yaml) for the 6 test scenarios:
# - Terminal shell in container: interactive shell spawned in a container
# - Read sensitive file untrusted: non-trusted binary opening /etc/shadow
# - Packet socket / outbound C2 tools: nc, ncat, nmap, curl/wget in unexpected contexts
# Note: Default Falco rules generally DO NOT flag:
#   - legitimate app binary (python3) reading /etc/passwd or scanning internal container IPs
#   - executing a newly dropped binary under /tmp/payload unless a specific rule triggers
#   - python3 reading /proc/1/environ inside a python container
#   - postgres making an outbound connection without an explicit egress blocklist rule
FALCO_SHELL_PROCS = {"sh", "bash", "ash", "dash", "zsh"}
FALCO_SENSITIVE_FILES = {"/etc/shadow", "/etc/gshadow", "/etc/sudoers"}
FALCO_NET_TOOLS = {"nc", "ncat", "nmap", "socat"}
FALCO_PRIV_TOOLS = {"mount", "umount", "nsenter", "setcap"}


def parse_falco_jsonl(path: Path) -> List[Dict[str, Any]]:
    """Parse real JSON alert lines emitted by Falco."""
    alerts: List[Dict[str, Any]] = []
    if not path.exists():
        return alerts
    for line in path.read_text(encoding="utf-8").splitlines():
        text = line.strip()
        if not text:
            continue
        try:
            alerts.append(json.loads(text))
        except json.JSONDecodeError:
            continue
    return alerts


def evaluate_falco_default_rules(event: NormalizedEvent) -> List[Dict[str, Any]]:
    """Simulate Falco default rule coverage against a NormalizedEvent."""
    hits: List[Dict[str, Any]] = []

    if event.event_type == "PROCESS_EXEC":
        if event.process_name in FALCO_SHELL_PROCS:
            hits.append({"rule": "Terminal shell in container", "priority": "Notice"})
        elif event.process_name in FALCO_NET_TOOLS:
            hits.append({"rule": "Launch Suspicious Network Tool in Container", "priority": "Notice"})
        elif event.process_name in FALCO_PRIV_TOOLS:
            hits.append({"rule": "Mount Launched in Privileged Container", "priority": "Restricted"})

    elif event.event_type == "FILE_OPEN" and event.file_path:
        if event.file_path in FALCO_SENSITIVE_FILES and event.process_name not in {"passwd", "shadow"}:
            hits.append({"rule": "Read sensitive file untrusted", "priority": "Warning"})

    return hits
