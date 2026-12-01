"""Tests for BehavioralProfiler convergence and DriftDetector rule accuracy."""

from pathlib import Path

from engine.detector import DriftDetector
from engine.models import NormalizedEvent
from engine.profiler import BehavioralProfiler
from telemetry.normalizer import TraceeNormalizer
from telemetry.sample_stream import generate_attack_events, generate_benign_events


def test_profiler_learns_and_converges(tmp_path: Path):
    norm = TraceeNormalizer()
    events = [
        NormalizedEvent.from_dict(ev)
        for raw in generate_benign_events(cycles=25)
        if (ev := norm.normalize(raw)) is not None
    ]

    profiler = BehavioralProfiler(window_size=20, stability_windows=2)
    profiler.learn_stream(events)

    profile_file = tmp_path / "profile.json"
    profiler.save(profile_file)
    loaded = BehavioralProfiler.load(profile_file)

    assert "nginx:alpine" in loaded
    assert "testbed-flask_api:latest" in loaded
    assert "postgres:16-alpine" in loaded
    assert profiler.all_converged() is True


def test_detector_zero_false_positives_and_catches_all_6_attacks(tmp_path: Path):
    norm = TraceeNormalizer()
    train_events = [
        NormalizedEvent.from_dict(ev)
        for raw in generate_benign_events(cycles=20)
        if (ev := norm.normalize(raw)) is not None
    ]
    profiler = BehavioralProfiler()
    profiler.learn_stream(train_events)
    profile_file = tmp_path / "profile.json"
    profiler.save(profile_file)

    detector = DriftDetector(profiles=BehavioralProfiler.load(profile_file))

    # Benign unseen events (e.g. new WAL file IDs) should produce zero alerts
    benign_eval = [
        NormalizedEvent.from_dict(ev)
        for raw in generate_benign_events(cycles=30)
        if (ev := norm.normalize(raw)) is not None
    ]
    for ev in benign_eval:
        assert detector.evaluate(ev) == []

    # All 6 attack scenarios must raise at least one drift alert
    attacks = generate_attack_events()
    detected_labels = set()
    for raw in attacks:
        label = raw["_ground_truth_label"]
        ev = NormalizedEvent.from_dict(norm.normalize(raw))
        alerts = detector.evaluate(ev)
        if alerts:
            detected_labels.add(label)
            assert alerts[0].detection_latency_ms >= 0.0
            assert alerts[0].containment_command.startswith("docker ")

    assert len(detected_labels) == 6
