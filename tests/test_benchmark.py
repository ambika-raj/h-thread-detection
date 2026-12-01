"""Tests for the head-to-head benchmark evaluation pipeline."""

from pathlib import Path

from scripts.benchmark import run_benchmark


def test_benchmark_outputs_csv_and_metrics(tmp_path: Path):
    summary = run_benchmark(out_dir=tmp_path, train_cycles=15, eval_benign_cycles=20)
    drift = summary["systems"]["drift_detector"]
    falco = summary["systems"]["falco_baseline"]

    assert drift["recall"] > falco["recall"]
    assert drift["fpr"] == 0.0
    assert (tmp_path / "benchmark_summary.json").exists()
    assert (tmp_path / "benchmark_metrics.csv").exists()
    assert (tmp_path / "per_scenario_comparison.csv").exists()
    assert (tmp_path / "benchmark_report.md").exists()
