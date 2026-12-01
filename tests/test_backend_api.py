"""Integration tests for the FastAPI backend endpoints."""

from fastapi.testclient import TestClient

from backend.db import init_db
from backend.main import app


init_db()
client = TestClient(app)


def test_health_and_container_alert_flow():
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}

    c_resp = client.post(
        "/api/containers",
        json={
            "container_id": "a1b2c3d4e5f6",
            "container_name": "target_nginx",
            "image_name": "nginx:alpine",
            "status": "MONITORED",
            "profile_json": {
                "image_name": "nginx:alpine",
                "allowed_process_edges": [
                    {"parent": "docker-entrypoint", "process": "nginx", "executable": "/usr/sbin/nginx"}
                ],
                "allowed_file_prefixes": ["/etc/nginx/*"],
                "allowed_network_destinations": [{"cidr": "172.18.0.0/16", "port": 5000}],
            },
            "convergence_status": True,
        },
    )
    assert c_resp.status_code == 200

    # Ingest a drifting event (interactive shell spawn)
    ingest_resp = client.post(
        "/api/events/ingest",
        json={
            "timestamp": "2026-11-23T15:00:00Z",
            "container_id": "a1b2c3d4e5f6",
            "image_name": "nginx:alpine",
            "event_type": "PROCESS_EXEC",
            "pid": 4101,
            "ppid": 1002,
            "process_name": "sh",
            "parent_process": "nginx",
            "executable_path": "/bin/sh",
            "uid": 0,
        },
    )
    assert ingest_resp.status_code == 200
    body = ingest_resp.json()
    assert body["drift_detected"] is True
    assert len(body["alerts"]) >= 1

    alert_id = body["alerts"][0]["id"]
    patch_resp = client.patch(f"/api/alerts/{alert_id}/status", json={"status": "ACKNOWLEDGED"})
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "ACKNOWLEDGED"

    # Dry-run containment check
    contain_resp = client.post(
        "/api/containers/a1b2c3d4e5f6/contain",
        json={"action": "pause", "execute": False},
    )
    assert contain_resp.status_code == 200
    assert contain_resp.json()["dry_run"] is True
    assert contain_resp.json()["command"] == "docker pause a1b2c3d4e5f6"
