"""Tests for Tracee event normalization, file prefix generalization, and subnet normalization."""

from engine.normalizer_utils import (
    is_high_sensitivity_path,
    network_dest_allowed,
    normalize_file_prefix,
    normalize_network_dest,
    path_matches_allowlist,
)
from telemetry.normalizer import TraceeNormalizer


def test_tracee_normalizer_drops_host_events():
    norm = TraceeNormalizer()
    host_event = {
        "eventName": "sched_process_exec",
        "processId": 500,
        "parentProcessId": 1,
        "processName": "systemd",
        "args": [{"name": "pathname", "value": "/lib/systemd/systemd"}],
    }
    assert norm.normalize(host_event) is None


def test_tracee_normalizer_extracts_exec_and_parent_fallback():
    norm = TraceeNormalizer()
    parent_ev = {
        "timestamp": "2026-11-23T14:00:00Z",
        "eventName": "sched_process_exec",
        "processId": 1001,
        "parentProcessId": 1,
        "processName": "nginx",
        "parentProcessName": "docker-entrypoint",
        "container": {"id": "a1b2c3d4e5f67890", "imageName": "docker.io/library/nginx:alpine"},
        "args": [{"name": "pathname", "value": "/usr/sbin/nginx"}],
    }
    child_ev = {
        "timestamp": "2026-11-23T14:05:12Z",
        "eventName": "sched_process_exec",
        "processId": 1042,
        "parentProcessId": 1001,
        "processName": "sh",
        "container": {"id": "a1b2c3d4e5f67890", "imageName": "nginx:alpine"},
        "args": [{"name": "pathname", "value": "/bin/sh"}],
    }

    p = norm.normalize(parent_ev)
    assert p is not None
    assert p["container_id"] == "a1b2c3d4e5f6"
    assert p["image_name"] == "nginx:alpine"

    c = norm.normalize(child_ev)
    assert c is not None
    assert c["parent_process"] == "nginx"
    assert c["event_type"] == "PROCESS_EXEC"
    assert c["executable_path"] == "/bin/sh"


def test_file_prefix_generalization_preserves_sensitive_paths():
    wal_prefix = normalize_file_prefix("/var/lib/postgresql/data/pg_wal/000000010000000000000001")
    assert wal_prefix == "/var/lib/postgresql/data/*"
    assert path_matches_allowlist(
        "/var/lib/postgresql/data/pg_wal/000000010000000000000099", [wal_prefix]
    )

    assert normalize_file_prefix("/etc/shadow") == "/etc/shadow"
    assert normalize_file_prefix("/etc/passwd") == "/etc/passwd"
    assert is_high_sensitivity_path("/etc/shadow") is True
    assert is_high_sensitivity_path("/proc/1/environ") is True
    assert not path_matches_allowlist("/etc/shadow", ["/etc/nginx/*"])


def test_dynamic_container_ip_subnet_normalization():
    cidr, port = normalize_network_dest("172.18.0.3", 5432)
    assert cidr == "172.18.0.0/16"
    assert port == 5432
    # Different container IP in same Docker bridge subnet after restart must match
    assert network_dest_allowed("172.18.0.9", 5432, [(cidr, port)]) is True
    # External IP must NOT match internal subnet and must stay /32
    ext_cidr, ext_port = normalize_network_dest("198.51.100.42", 4444)
    assert ext_cidr == "198.51.100.42/32"
    assert network_dest_allowed("198.51.100.42", 4444, [(cidr, port)]) is False
