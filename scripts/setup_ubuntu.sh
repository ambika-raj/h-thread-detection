#!/usr/bin/env bash
set -euo pipefail

# Phase 2: Ubuntu 24.04 LTS Lab Setup Script
# Prepares Docker Engine, BTF check for CO-RE eBPF, Python virtual environment,
# and pulls Aqua Tracee + Falco images.

echo "[setup] Checking OS and kernel BTF support..."
uname -a
if [[ -e /sys/kernel/btf/vmlinux ]]; then
  echo "[setup] Kernel BTF found (/sys/kernel/btf/vmlinux) — CO-RE modern_ebpf supported."
else
  echo "[warn] /sys/kernel/btf/vmlinux missing. Ensure kernel >= 5.8 with CONFIG_DEBUG_INFO_BTF=y."
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "[setup] Installing Docker Engine..."
  sudo apt-get update
  sudo apt-get install -y ca-certificates curl gnupg python3-venv python3-pip
  curl -fsSL https://get.docker.com | sudo sh
  sudo usermod -aG docker "$USER"
  echo "[setup] Docker installed. Log out and back in if non-root docker fails."
fi

echo "[setup] Creating Python virtual environment (.venv)..."
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r backend/requirements.txt pytest

echo "[setup] Pulling eBPF telemetry images (Aqua Tracee & Falco)..."
docker pull aquasec/tracee:latest
docker pull falcosecurity/falco:0.40.0

echo "[setup] Setup complete. Next: cd testbed && docker compose up -d --build"
