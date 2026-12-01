"""Behavioral profiler (Learning Mode).

Consumes normalized runtime events during a controlled baseline traffic window,
constructs image-scoped allowlist profiles, and tracks profile convergence so
administrators know when learning can safely transition to enforcement.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Iterable, Optional

from engine.models import ImageProfile, NormalizedEvent
from engine.normalizer_utils import normalize_file_prefix, normalize_network_dest


class BehavioralProfiler:
    """Learns deterministic per-image behavioral allowlists from normal workloads."""

    def __init__(self, window_size: int = 25, stability_windows: int = 3) -> None:
        self.profiles: Dict[str, ImageProfile] = {}
        self.window_size = window_size
        self.stability_windows = stability_windows

    def _get_or_create(self, image_name: str) -> ImageProfile:
        if image_name not in self.profiles:
            prof = ImageProfile(image_name=image_name)
            prof.convergence.window_size = self.window_size
            self.profiles[image_name] = prof
        return self.profiles[image_name]

    def observe(self, event: NormalizedEvent) -> bool:
        """Record a single event into its image profile. Returns True if new behavior."""
        profile = self._get_or_create(event.image_name)
        is_new = False

        if event.event_type == "PROCESS_EXEC":
            exec_path = event.executable_path or event.process_name
            edge = (event.parent_process, event.process_name, exec_path)
            pair = (event.parent_process, event.process_name)
            if edge not in profile.allowed_process_edges:
                profile.allowed_process_edges.add(edge)
                is_new = True
            if pair not in profile.allowed_lineage_pairs:
                profile.allowed_lineage_pairs.add(pair)
                is_new = True
            if exec_path not in profile.allowed_executables:
                profile.allowed_executables.add(exec_path)
                is_new = True

        elif event.event_type == "FILE_OPEN" and event.file_path:
            # Also learn the process lineage pair observed opening files if already running
            prefix = normalize_file_prefix(event.file_path)
            if prefix not in profile.allowed_file_prefixes:
                profile.allowed_file_prefixes.add(prefix)
                is_new = True

        elif (
            event.event_type == "NETWORK_CONNECT"
            and event.dest_ip is not None
            and event.dest_port is not None
        ):
            dest = normalize_network_dest(event.dest_ip, event.dest_port)
            if dest not in profile.allowed_network_destinations:
                profile.allowed_network_destinations.add(dest)
                is_new = True

        profile.convergence.record(is_new_behavior=is_new, stability_windows=self.stability_windows)
        return is_new

    def learn_stream(self, events: Iterable[NormalizedEvent]) -> Dict[str, ImageProfile]:
        for ev in events:
            self.observe(ev)
        return self.profiles

    def all_converged(self) -> bool:
        return bool(self.profiles) and all(p.convergence.converged for p in self.profiles.values())

    def to_dict(self) -> Dict[str, object]:
        return {
            "schema_version": "1.0",
            "images": {name: prof.to_dict() for name, prof in sorted(self.profiles.items())},
        }

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> Dict[str, ImageProfile]:
        raw = json.loads(path.read_text(encoding="utf-8"))
        images = raw.get("images", raw)
        return {
            image_name: ImageProfile.from_dict(prof_data)
            for image_name, prof_data in images.items()
        }
