"""Data models for normalized events, learned image profiles, and drift alerts."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple


@dataclass(frozen=True)
class NormalizedEvent:
    timestamp: str
    container_id: str
    image_name: str
    event_type: str  # PROCESS_EXEC | FILE_OPEN | NETWORK_CONNECT
    pid: int
    ppid: int
    process_name: str
    parent_process: str
    executable_path: Optional[str] = None
    file_path: Optional[str] = None
    dest_ip: Optional[str] = None
    dest_port: Optional[int] = None
    uid: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "NormalizedEvent":
        return cls(
            timestamp=str(data.get("timestamp", "")),
            container_id=str(data.get("container_id", "")),
            image_name=str(data.get("image_name", "")),
            event_type=str(data.get("event_type", "")),
            pid=int(data.get("pid") or 0),
            ppid=int(data.get("ppid") or 0),
            process_name=str(data.get("process_name") or "unknown"),
            parent_process=str(data.get("parent_process") or "unknown"),
            executable_path=data.get("executable_path"),
            file_path=data.get("file_path"),
            dest_ip=data.get("dest_ip"),
            dest_port=int(data["dest_port"]) if data.get("dest_port") is not None else None,
            uid=int(data.get("uid") or 0),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ConvergenceStats:
    total_events: int = 0
    window_size: int = 25
    window_history: List[int] = field(default_factory=list)
    current_window_events: int = 0
    current_window_new_behaviors: int = 0
    consecutive_zero_windows: int = 0
    converged: bool = False

    def record(self, is_new_behavior: bool, stability_windows: int = 3) -> None:
        self.total_events += 1
        self.current_window_events += 1
        if is_new_behavior:
            self.current_window_new_behaviors += 1
            self.consecutive_zero_windows = 0

        if self.current_window_events >= self.window_size:
            new_count = self.current_window_new_behaviors
            self.window_history.append(new_count)
            if new_count == 0:
                self.consecutive_zero_windows += 1
            else:
                self.consecutive_zero_windows = 0
            if self.consecutive_zero_windows >= stability_windows:
                self.converged = True
            self.current_window_events = 0
            self.current_window_new_behaviors = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ConvergenceStats":
        return cls(
            total_events=int(data.get("total_events", 0)),
            window_size=int(data.get("window_size", 25)),
            window_history=list(data.get("window_history", [])),
            current_window_events=int(data.get("current_window_events", 0)),
            current_window_new_behaviors=int(data.get("current_window_new_behaviors", 0)),
            consecutive_zero_windows=int(data.get("consecutive_zero_windows", 0)),
            converged=bool(data.get("converged", False)),
        )


@dataclass
class ImageProfile:
    image_name: str
    allowed_process_edges: Set[Tuple[str, str, str]] = field(default_factory=set)
    allowed_lineage_pairs: Set[Tuple[str, str]] = field(default_factory=set)
    allowed_executables: Set[str] = field(default_factory=set)
    allowed_file_prefixes: Set[str] = field(default_factory=set)
    allowed_network_destinations: Set[Tuple[str, int]] = field(default_factory=set)
    convergence: ConvergenceStats = field(default_factory=ConvergenceStats)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "image_name": self.image_name,
            "allowed_process_edges": [
                {"parent": p, "process": c, "executable": e}
                for (p, c, e) in sorted(self.allowed_process_edges)
            ],
            "allowed_lineage_pairs": [
                [p, c] for (p, c) in sorted(self.allowed_lineage_pairs)
            ],
            "allowed_executables": sorted(self.allowed_executables),
            "allowed_file_prefixes": sorted(self.allowed_file_prefixes),
            "allowed_network_destinations": [
                {"cidr": cidr, "port": port}
                for (cidr, port) in sorted(self.allowed_network_destinations)
            ],
            "convergence": self.convergence.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ImageProfile":
        edges = {
            (str(e["parent"]), str(e["process"]), str(e["executable"]))
            for e in data.get("allowed_process_edges", [])
        }
        pairs = {
            (str(p[0]), str(p[1])) for p in data.get("allowed_lineage_pairs", [])
        }
        if not pairs and edges:
            pairs = {(p, c) for (p, c, _) in edges}
        executables = {str(x) for x in data.get("allowed_executables", [])}
        if not executables and edges:
            executables = {e for (_, _, e) in edges}
        file_prefixes = {str(f) for f in data.get("allowed_file_prefixes", [])}
        net_dests = {
            (str(n["cidr"]), int(n["port"]))
            for n in data.get("allowed_network_destinations", [])
        }
        convergence = ConvergenceStats.from_dict(data.get("convergence", {}))
        return cls(
            image_name=str(data["image_name"]),
            allowed_process_edges=edges,
            allowed_lineage_pairs=pairs,
            allowed_executables=executables,
            allowed_file_prefixes=file_prefixes,
            allowed_network_destinations=net_dests,
            convergence=convergence,
        )


@dataclass
class DriftAlert:
    timestamp: str
    container_id: str
    image_name: str
    drift_type: str
    severity: str
    summary: str
    evidence: Dict[str, Any]
    recommended_action: str
    containment_command: str
    detection_latency_ms: float
    event: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
