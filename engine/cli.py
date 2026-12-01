"""CLI entrypoint for Behavioral Profiling (--mode learn) and Drift Detection (--mode detect)."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Iterable, Optional

from engine.detector import DriftDetector
from engine.models import DriftAlert, NormalizedEvent
from engine.profiler import BehavioralProfiler
from telemetry.normalizer import TraceeNormalizer


def _iter_normalized_events(
    lines: Iterable[str], target_images: Optional[set[str]] = None
) -> Iterable[NormalizedEvent]:
    normalizer = TraceeNormalizer(target_images=target_images)
    for norm_dict in normalizer.normalize_stream(lines):
        yield NormalizedEvent.from_dict(norm_dict)


def _post_alert(backend_url: str, alert: DriftAlert) -> None:
    endpoint = backend_url.rstrip("/") + "/api/alerts"
    payload = {
        "timestamp": alert.timestamp,
        "container_id": alert.container_id,
        "image_name": alert.image_name,
        "drift_type": alert.drift_type,
        "severity": alert.severity,
        "summary": alert.summary,
        "evidence": alert.evidence,
        "recommended_action": alert.recommended_action,
        "containment_command": alert.containment_command,
        "detection_latency_ms": alert.detection_latency_ms,
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=2):
            pass
    except urllib.error.URLError as exc:
        print(f"[warn] Failed to post alert to backend ({endpoint}): {exc}", file=sys.stderr)


def run_learn(
    input_path: Optional[Path],
    profile_path: Path,
    window_size: int,
    stability_windows: int,
    target_images: Optional[set[str]],
) -> int:
    profiler = BehavioralProfiler(window_size=window_size, stability_windows=stability_windows)
    fh = input_path.open("r", encoding="utf-8") if input_path else sys.stdin
    try:
        count = 0
        for event in _iter_normalized_events(fh, target_images=target_images):
            profiler.observe(event)
            count += 1
    finally:
        if input_path:
            fh.close()

    profiler.save(profile_path)
    print(f"[learn] Processed {count} container events. Saved profiles to {profile_path}")
    for name, prof in sorted(profiler.profiles.items()):
        print(
            f"  - {name}: edges={len(prof.allowed_process_edges)}, "
            f"file_prefixes={len(prof.allowed_file_prefixes)}, "
            f"net_dests={len(prof.allowed_network_destinations)}, "
            f"converged={prof.convergence.converged}"
        )
    return 0


def run_detect(
    input_path: Optional[Path],
    profile_path: Path,
    alerts_out: Optional[Path],
    backend_url: Optional[str],
    docker_network: str,
    target_images: Optional[set[str]],
) -> int:
    profiles = BehavioralProfiler.load(profile_path)
    detector = DriftDetector(profiles=profiles, docker_network=docker_network)

    out_fh = alerts_out.open("w", encoding="utf-8") if alerts_out else None
    in_fh = input_path.open("r", encoding="utf-8") if input_path else sys.stdin

    alert_count = 0
    event_count = 0
    try:
        for event in _iter_normalized_events(in_fh, target_images=target_images):
            event_count += 1
            for alert in detector.evaluate(event):
                alert_count += 1
                line = json.dumps(alert.to_dict())
                print(
                    f"[ALERT][{alert.severity}][{alert.drift_type}] "
                    f"container={alert.container_id} ({alert.image_name}) "
                    f"latency={alert.detection_latency_ms}ms :: {alert.summary} | "
                    f"cmd: {alert.containment_command}"
                )
                if out_fh:
                    out_fh.write(line + "\n")
                    out_fh.flush()
                if backend_url:
                    _post_alert(backend_url, alert)
    finally:
        if input_path:
            in_fh.close()
        if out_fh:
            out_fh.close()

    print(f"[detect] Evaluated {event_count} events; raised {alert_count} drift alerts.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Image-Scoped Behavioral Profiling & Runtime Drift Detection Engine"
    )
    parser.add_argument("--mode", choices=["learn", "detect"], required=True)
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Path to raw Tracee or normalized JSONL file (defaults to stdin).",
    )
    parser.add_argument(
        "--profile",
        type=Path,
        default=Path("profile.json"),
        help="Path to behavioral profile JSON file.",
    )
    parser.add_argument("--window-size", type=int, default=25)
    parser.add_argument("--stability-windows", type=int, default=3)
    parser.add_argument("--alerts-out", type=Path, default=None)
    parser.add_argument("--backend-url", type=str, default=None)
    parser.add_argument("--docker-network", type=str, default="testbed_app_net")
    parser.add_argument(
        "--images",
        type=str,
        default="",
        help="Comma-separated container image names to monitor (empty = all).",
    )

    args = parser.parse_args()
    target_images = {x.strip() for x in args.images.split(",") if x.strip()} or None

    if args.mode == "learn":
        return run_learn(
            input_path=args.input,
            profile_path=args.profile,
            window_size=args.window_size,
            stability_windows=args.stability_windows,
            target_images=target_images,
        )
    return run_detect(
        input_path=args.input,
        profile_path=args.profile,
        alerts_out=args.alerts_out,
        backend_url=args.backend_url,
        docker_network=args.docker_network,
        target_images=target_images,
    )


if __name__ == "__main__":
    raise SystemExit(main())
