"""Raw Aqua Tracee JSON event normalizer.

Transforms raw Tracee eBPF events (sched_process_exec, security_file_open,
security_socket_connect) into the flat Phase 1 NormalizedEvent schema while
stripping non-container host noise and maintaining a per-container PID->comm
cache to resolve parent process names reliably.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, Iterator, Optional


EVENT_TYPE_MAP = {
    "sched_process_exec": "PROCESS_EXEC",
    "execve": "PROCESS_EXEC",
    "security_file_open": "FILE_OPEN",
    "openat": "FILE_OPEN",
    "security_socket_connect": "NETWORK_CONNECT",
    "connect": "NETWORK_CONNECT",
}


class TraceeNormalizer:
    """Stateful normalizer for raw Aqua Tracee JSON streams."""

    def __init__(self, target_images: Optional[set[str]] = None) -> None:
        self.target_images = target_images
        # Maps (container_id, pid) -> process_name for parent_process fallback lookup
        self._pid_table: Dict[tuple[str, int], str] = {}

    @staticmethod
    def _parse_timestamp(raw_ts: Any) -> str:
        if isinstance(raw_ts, str):
            return raw_ts
        if isinstance(raw_ts, (int, float)):
            # Tracee emits nanoseconds since epoch in many versions
            seconds = raw_ts / 1e9 if raw_ts > 1e12 else raw_ts
            dt = datetime.fromtimestamp(seconds, tz=timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    @staticmethod
    def _extract_args(raw_event: Dict[str, Any]) -> Dict[str, Any]:
        args_list = raw_event.get("args") or []
        parsed: Dict[str, Any] = {}
        if isinstance(args_list, dict):
            return args_list
        for item in args_list:
            if isinstance(item, dict) and "name" in item:
                parsed[item["name"]] = item.get("value")
        return parsed

    @staticmethod
    def _extract_container_meta(raw_event: Dict[str, Any]) -> tuple[str, str]:
        container = raw_event.get("container") or {}
        if isinstance(container, dict):
            cid = str(container.get("id") or raw_event.get("containerId") or "")
            image = str(
                container.get("image")
                or container.get("imageName")
                or raw_event.get("containerImage")
                or ""
            )
        else:
            cid = str(raw_event.get("containerId") or "")
            image = str(raw_event.get("containerImage") or "")

        # Strip sha256/registry prefixes only if needed, keep clean repo:tag
        if image.startswith("docker.io/library/"):
            image = image[len("docker.io/library/") :]
        elif image.startswith("docker.io/"):
            image = image[len("docker.io/") :]

        return cid[:12] if cid else "", image

    @staticmethod
    def _extract_network_target(args: Dict[str, Any]) -> tuple[Optional[str], Optional[int]]:
        remote_addr = args.get("remote_addr") or args.get("addr") or args.get("sockaddr")
        dest_ip: Optional[str] = None
        dest_port: Optional[int] = None

        if isinstance(remote_addr, dict):
            family = str(remote_addr.get("sa_family") or "")
            if family in ("", "AF_INET", "AF_INET6"):
                dest_ip = (
                    remote_addr.get("sin_addr")
                    or remote_addr.get("sin6_addr")
                    or remote_addr.get("ip")
                )
                raw_port = (
                    remote_addr.get("sin_port")
                    or remote_addr.get("sin6_port")
                    or remote_addr.get("port")
                )
                if raw_port is not None:
                    try:
                        dest_port = int(raw_port)
                    except (TypeError, ValueError):
                        dest_port = None
        elif isinstance(remote_addr, str) and ":" in remote_addr:
            host, _, port_str = remote_addr.rpartition(":")
            dest_ip = host.strip("[]")
            try:
                dest_port = int(port_str)
            except ValueError:
                dest_port = None

        if not dest_ip:
            dest_ip = args.get("dest_ip")
        if dest_port is None and args.get("dest_port") is not None:
            try:
                dest_port = int(args["dest_port"])
            except (TypeError, ValueError):
                dest_port = None

        return (str(dest_ip) if dest_ip else None), dest_port

    def normalize(self, raw_event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Normalize a single Tracee JSON object. Returns None if irrelevant/host-only."""
        # Fast-path if already normalized
        if "event_type" in raw_event and "image_name" in raw_event and "container_id" in raw_event:
            return raw_event

        raw_name = str(raw_event.get("eventName") or raw_event.get("event_name") or "")
        event_type = EVENT_TYPE_MAP.get(raw_name)
        if not event_type:
            return None

        container_id, image_name = self._extract_container_meta(raw_event)
        if not container_id or not image_name:
            # Drop host-level events that have no container context
            return None

        if self.target_images and image_name not in self.target_images:
            return None

        pid = int(raw_event.get("processId") or raw_event.get("hostProcessId") or raw_event.get("pid") or 0)
        ppid = int(raw_event.get("parentProcessId") or raw_event.get("hostParentProcessId") or raw_event.get("ppid") or 0)
        uid = int(raw_event.get("userId") or raw_event.get("uid") or 0)
        process_name = str(raw_event.get("processName") or raw_event.get("comm") or "unknown")

        args = self._extract_args(raw_event)
        parent_process = str(
            raw_event.get("parentProcessName")
            or raw_event.get("parent_process")
            or self._pid_table.get((container_id, ppid), "")
            or "unknown"
        )

        # Update PID lookup table for descendant processes
        if pid > 0 and process_name != "unknown":
            self._pid_table[(container_id, pid)] = process_name

        executable_path: Optional[str] = None
        file_path: Optional[str] = None
        dest_ip: Optional[str] = None
        dest_port: Optional[int] = None

        if event_type == "PROCESS_EXEC":
            executable_path = str(
                args.get("pathname")
                or args.get("cmdpath")
                or raw_event.get("executable_path")
                or process_name
            )
            if not process_name or process_name == "unknown":
                process_name = executable_path.rsplit("/", 1)[-1]
        elif event_type == "FILE_OPEN":
            file_path = str(args.get("pathname") or args.get("file_path") or "") or None
            if not file_path:
                return None
        elif event_type == "NETWORK_CONNECT":
            dest_ip, dest_port = self._extract_network_target(args)
            if not dest_ip or dest_port is None:
                return None

        return {
            "timestamp": self._parse_timestamp(raw_event.get("timestamp")),
            "container_id": container_id,
            "image_name": image_name,
            "event_type": event_type,
            "pid": pid,
            "ppid": ppid,
            "process_name": process_name,
            "parent_process": parent_process,
            "executable_path": executable_path,
            "file_path": file_path,
            "dest_ip": dest_ip,
            "dest_port": dest_port,
            "uid": uid,
        }

    def normalize_stream(self, lines: Iterable[str]) -> Iterator[Dict[str, Any]]:
        """Yield normalized dicts from an iterable of JSON lines."""
        for line in lines:
            text = line.strip()
            if not text:
                continue
            try:
                raw = json.loads(text)
            except json.JSONDecodeError:
                continue
            normalized = self.normalize(raw)
            if normalized is not None:
                yield normalized


def main() -> None:
    normalizer = TraceeNormalizer()
    for event in normalizer.normalize_stream(sys.stdin):
        print(json.dumps(event), flush=True)


if __name__ == "__main__":
    main()
