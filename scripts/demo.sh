#!/usr/bin/env bash
set -euo pipefail

# 5-Minute Live Viva Demonstration Script

echo "=== Step 1: Launch 3-Container Target Testbed (nginx + Flask + PostgreSQL) ==="
(cd testbed && docker compose up -d --build)
sleep 5

echo "=== Step 2: Verify Testbed Health ==="
curl -s http://localhost:8080/health && echo ""
curl -s -X POST http://localhost:8080/items -H "Content-Type: application/json" -d '{"name":"sensor_1"}' && echo ""
curl -s http://localhost:8080/items && echo ""

echo "=== Step 3: Run Behavioral Learning & Benchmark Pipeline ==="
python3 -m telemetry.sample_stream --mode benign --cycles 25 --out data/benign_train.jsonl
python3 -m engine.cli --mode learn --input data/benign_train.jsonl --profile data/profile.json
python3 -m scripts.benchmark --out-dir results

echo "=== Step 4: Simulate Stealthy LotL Attack & Inspect Drift Alerts ==="
python3 -m telemetry.sample_stream --mode attack --out data/attack_events.jsonl
python3 -m engine.cli --mode detect --input data/attack_events.jsonl --profile data/profile.json --alerts-out results/demo_alerts.jsonl

echo "=== Demo Complete. Check results/benchmark_report.md and results/demo_alerts.jsonl ==="
