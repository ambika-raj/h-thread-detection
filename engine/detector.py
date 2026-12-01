"""Deterministic Runtime Drift Detector (Enforce/Detect Mode).

Evaluates incoming normalized container events in O(1) average time against the
learned image allowlist profile and emits structured DriftAlerts with evidence
and human-in-the-loop containment commands (isolate before killing).
"""

from __future__ import annotations

import ipaddress
import time
from typing import Dict, List, Optional

from engine.models import DriftAlert, ImageProfile, NormalizedEvent
from engine.normalizer_utils import (
    is_high_sensitivity_path,
    is_untrusted_exec_path,
    network_dest_allowed,
    path_matches_allowlist,
)


PRIVILEGE_ESCALATION_BINARIES = {"mount", "umount", "su", "sudo", "nsenter", "setcap", "capsh"}


class DriftDetector:
    """Checks live container events against learned image-scoped behavioral profiles."""

    def __init__(
        self,
        profiles: Dict[str, ImageProfile],
        docker_network: str = "testbed_app_net",
    ) -> None:
        self.profiles = profiles
        self.docker_network = docker_network

    def _recommend_containment(self, container_id: str, drift_type: str) -> tuple[str, str]:
        if drift_type == "NETWORK_EGRESS_DRIFT":
            return (
                "Isolate container network access before killing to stop exfiltration while preserving forensic state.",
                f"docker network disconnect {self.docker_network} {container_id}",
            )
        if drift_type in ("EXECUTABLE_PATH_DRIFT", "PROCESS_LINEAGE_DRIFT"):
            return (
                "Pause container immediately to freeze suspicious process execution and preserve memory/logs for triage.",
                f"docker pause {container_id}",
            )
        return (
            "Pause container and inspect open file descriptors / process tree before terminating.",
            f"docker pause {container_id}",
        )

    def _build_alert(
        self,
        event: NormalizedEvent,
        drift_type: str,
        severity: str,
        summary: str,
        evidence: Dict[str, object],
        start_ns: int,
    ) -> DriftAlert:
        latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 4)
        action, cmd = self._recommend_containment(event.container_id, drift_type)
        return DriftAlert(
            timestamp=event.timestamp,
            container_id=event.container_id,
            image_name=event.image_name,
            drift_type=drift_type,
            severity=severity,
            summary=summary,
            evidence=evidence,
            recommended_action=action,
            containment_command=cmd,
            detection_latency_ms=latency_ms,
            event=event.to_dict(),
        )

    def evaluate(self, event: NormalizedEvent) -> List[DriftAlert]:
        """Evaluate one NormalizedEvent. Returns zero or more DriftAlerts."""
        start_ns = time.perf_counter_ns()
        profile = self.profiles.get(event.image_name)
        if profile is None:
            # Unprofiled container image running in enforce mode
            return [
                self._build_alert(
                    event=event,
                    drift_type="UNPROFILED_IMAGE_DRIFT",
                    severity="MEDIUM",
                    summary=f"No learned behavioral profile exists for image '{event.image_name}'",
                    evidence={"image_name": event.image_name, "event_type": event.event_type},
                    start_ns=start_ns,
                )
            ]

        alerts: List[DriftAlert] = []

        if event.event_type == "PROCESS_EXEC":
            exec_path = event.executable_path or event.process_name
            pair = (event.parent_process, event.process_name)
            edge = (event.parent_process, event.process_name, exec_path)

            if is_untrusted_exec_path(exec_path):
                alerts.append(
                    self._build_alert(
                        event=event,
                        drift_type="EXECUTABLE_PATH_DRIFT",
                        severity="CRITICAL",
                        summary=f"Untrusted executable launched from scratch directory: {exec_path}",
                        evidence={
                            "parent_process": event.parent_process,
                            "process_name": event.process_name,
                            "executable_path": exec_path,
                            "pid": event.pid,
                            "ppid": event.ppid,
                        },
                        start_ns=start_ns,
                    )
                )
            elif exec_path not in profile.allowed_executables:
                severity = "CRITICAL" if event.process_name in PRIVILEGE_ESCALATION_BINARIES else "HIGH"
                alerts.append(
                    self._build_alert(
                        event=event,
                        drift_type="EXECUTABLE_PATH_DRIFT",
                        severity=severity,
                        summary=f"Unseen executable '{exec_path}' spawned by '{event.parent_process}'",
                        evidence={
                            "parent_process": event.parent_process,
                            "process_name": event.process_name,
                            "executable_path": exec_path,
                            "allowed_executables": sorted(profile.allowed_executables),
                        },
                        start_ns=start_ns,
                    )
                )

            if pair not in profile.allowed_lineage_pairs or edge not in profile.allowed_process_edges:
                alerts.append(
                    self._build_alert(
                        event=event,
                        drift_type="PROCESS_LINEAGE_DRIFT",
                        severity="HIGH",
                        summary=(
                            f"Anomalous process lineage: {event.parent_process} -> "
                            f"{event.process_name} ({exec_path})"
                        ),
                        evidence={
                            "observed_edge": f"{event.parent_process} -> {event.process_name}",
                            "executable_path": exec_path,
                            "pid": event.pid,
                            "ppid": event.ppid,
                        },
                        start_ns=start_ns,
                    )
                )

        elif event.event_type == "FILE_OPEN" and event.file_path:
            if not path_matches_allowlist(event.file_path, profile.allowed_file_prefixes):
                sensitive = is_high_sensitivity_path(event.file_path)
                severity = "HIGH" if sensitive else "MEDIUM"
                alerts.append(
                    self._build_alert(
                        event=event,
                        drift_type="SENSITIVE_FILE_DRIFT",
                        severity=severity,
                        summary=(
                            f"{'Sensitive' if sensitive else 'Unseen'} file accessed by "
                            f"{event.process_name}: {event.file_path}"
                        ),
                        evidence={
                            "process_name": event.process_name,
                            "parent_process": event.parent_process,
                            "file_path": event.file_path,
                            "high_sensitivity": sensitive,
                            "uid": event.uid,
                        },
                        start_ns=start_ns,
                    )
                )

        elif (
            event.event_type == "NETWORK_CONNECT"
            and event.dest_ip is not None
            and event.dest_port is not None
        ):
            if not network_dest_allowed(
                event.dest_ip, event.dest_port, profile.allowed_network_destinations
            ):
                is_external = False
                try:
                    is_external = not ipaddress.ip_address(event.dest_ip).is_private
                except ValueError:
                    is_external = True
                severity = "CRITICAL" if is_external else "HIGH"
                alerts.append(
                    self._build_alert(
                        event=event,
                        drift_type="NETWORK_EGRESS_DRIFT",
                        severity=severity,
                        summary=(
                            f"Unseen outbound connection from {event.process_name} to "
                            f"{event.dest_ip}:{event.dest_port}"
                        ),
                        evidence={
                            "process_name": event.process_name,
                            "dest_ip": event.dest_ip,
                            "dest_port": event.dest_port,
                            "external_ip": is_external,
                            "allowed_destinations": [
                                f"{c}:{p}" for c, p in sorted(profile.allowed_network_destinations)
                            ],
                        },
                        start_ns=start_ns,
                    )
                )

        return alerts
