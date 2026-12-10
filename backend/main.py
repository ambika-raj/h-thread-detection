"""FastAPI backend for ingestion, profile inspection, alert triage, and controlled containment."""

from __future__ import annotations

import json
import os
import re
import subprocess
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from backend.db import (
    AlertModel,
    ContainerModel,
    EventModel,
    get_db,
    init_db,
    utcnow,
)
from backend.schemas import (
    AlertIn,
    AlertOut,
    AlertStatusPatch,
    ContainerOut,
    ContainerUpsert,
    ContainmentRequest,
    ContainmentResponse,
    NormalizedEventIn,
)
from engine.detector import DriftDetector
from engine.models import ImageProfile, NormalizedEvent
from engine.profiler import BehavioralProfiler


SAFE_DOCKER_ID_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")
PROFILE_PATH = Path(os.environ.get("PROFILE_PATH", "profile.json"))
BENCHMARK_JSON_PATH = Path(os.environ.get("BENCHMARK_JSON_PATH", "results/benchmark_summary.json"))


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="Container Drift Detector API",
    version="1.0.0",
    description="Image-Scoped Behavioral Profiling & Runtime Drift Detection Backend",
    lifespan=lifespan,
)

# app.add_middleware(
#     CORSMiddleware,
#     allow_origins=["*"],
#     allow_credentials=True,
#     allow_methods=["*"],
#     allow_headers=["*"],
# )

FRONTEND_ORIGINS = os.getenv(
    "FRONTEND_ORIGINS",
    "http://localhost:5173,http://127.0.0.1:5173"
).split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=FRONTEND_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)


def _alert_to_out(row: AlertModel) -> AlertOut:
    timestamp = row.timestamp
    return AlertOut(
        id=row.id,
        timestamp=timestamp.isoformat() if isinstance(timestamp, datetime) else timestamp,
        container_id=row.container_id,
        image_name=row.image_name,
        drift_type=row.drift_type,
        severity=row.severity,
        summary=row.summary,
        evidence=row.evidence_json or {},
        recommended_action=row.recommended_action,
        containment_command=row.containment_command,
        status=row.status,
        detection_latency_ms=row.detection_latency_ms,
    )


def _container_to_out(row: ContainerModel) -> ContainerOut:
    return ContainerOut(
        id=row.id,
        container_id=row.container_id,
        container_name=row.container_name,
        image_name=row.image_name,
        status=row.status,
        profile_json=row.profile_json or {},
        convergence_status=bool(row.convergence_status),
        updated_at=row.updated_at.isoformat() if row.updated_at else "",
    )


# @app.get("/health")
# def health() -> Dict[str, str]:
#     return {"status": "ok"}

@app.get("/health")
def health(db: Session = Depends(get_db)) -> Dict[str, str]:
    try:
        db.execute(text("SELECT 1"))
        return {
            "status": "ok",
            "database": "connected"
        }
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="Database unavailable"
        ) from exc



@app.get("/api/containers", response_model=List[ContainerOut])
def list_containers(db: Session = Depends(get_db)) -> List[ContainerOut]:
    rows = db.query(ContainerModel).order_by(ContainerModel.id.asc()).all()
    return [_container_to_out(r) for r in rows]


@app.post("/api/containers", response_model=ContainerOut)
def upsert_container(payload: ContainerUpsert, db: Session = Depends(get_db)) -> ContainerOut:
    existing = (
        db.query(ContainerModel)
        .filter(ContainerModel.container_id == payload.container_id)
        .first()
    )
    if existing:
        existing.container_name = payload.container_name
        existing.image_name = payload.image_name
        existing.status = payload.status
        existing.profile_json = payload.profile_json
        existing.convergence_status = payload.convergence_status
        existing.updated_at = utcnow()
        db.commit()
        db.refresh(existing)
        return _container_to_out(existing)

    row = ContainerModel(
        container_id=payload.container_id,
        container_name=payload.container_name,
        image_name=payload.image_name,
        status=payload.status,
        profile_json=payload.profile_json,
        convergence_status=payload.convergence_status,
        updated_at=utcnow(),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return _container_to_out(row)


@app.post("/api/profiles/sync")
def sync_profiles_from_file(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Load learned profiles from PROFILE_PATH and attach them to registered containers."""
    if not PROFILE_PATH.exists():
        raise HTTPException(status_code=404, detail=f"Profile file not found: {PROFILE_PATH}")

    profiles = BehavioralProfiler.load(PROFILE_PATH)
    updated = 0
    for image_name, prof in profiles.items():
        containers = (
            db.query(ContainerModel)
            .filter(ContainerModel.image_name == image_name)
            .all()
        )
        if not containers:
            row = ContainerModel(
                container_id=image_name.replace(":", "_")[:12],
                container_name=image_name.split(":")[0],
                image_name=image_name,
                status="MONITORED",
                profile_json=prof.to_dict(),
                convergence_status=prof.convergence.converged,
                updated_at=utcnow(),
            )
            db.add(row)
            updated += 1
        else:
            for c in containers:
                c.profile_json = prof.to_dict()
                c.convergence_status = prof.convergence.converged
                c.updated_at = utcnow()
                updated += 1
    db.commit()
    return {"synced_containers": updated, "images": list(profiles.keys())}


@app.get("/api/alerts", response_model=List[AlertOut])
def list_alerts(
    status: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
) -> List[AlertOut]:
    query = db.query(AlertModel)
    if status:
        query = query.filter(AlertModel.status == status)
    if severity:
        query = query.filter(AlertModel.severity == severity)
    rows = query.order_by(AlertModel.id.desc()).limit(limit).all()
    return [_alert_to_out(r) for r in rows]


@app.post("/api/alerts", response_model=AlertOut, status_code=201)
def create_alert(payload: AlertIn, db: Session = Depends(get_db)) -> AlertOut:
    row = AlertModel(
        timestamp=payload.timestamp,
        container_id=payload.container_id,
        image_name=payload.image_name,
        drift_type=payload.drift_type,
        severity=payload.severity,
        summary=payload.summary,
        evidence_json=payload.evidence,
        recommended_action=payload.recommended_action,
        containment_command=payload.containment_command,
        status=payload.status,
        detection_latency_ms=payload.detection_latency_ms,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return _alert_to_out(row)


@app.patch("/api/alerts/{alert_id}/status", response_model=AlertOut)
def update_alert_status(
    alert_id: int,
    payload: AlertStatusPatch,
    db: Session = Depends(get_db),
) -> AlertOut:
    row = db.query(AlertModel).filter(AlertModel.id == alert_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Alert not found")
    row.status = payload.status
    db.commit()
    db.refresh(row)
    return _alert_to_out(row)


@app.post("/api/events/ingest")
def ingest_event(payload: NormalizedEventIn, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Evaluate a normalized event against stored profile and persist only if drift occurs."""
    # container = (
    #     db.query(ContainerModel)
    #     .filter(ContainerModel.image_name == payload.image_name)
    #     .first()
    # )
    # profiles: Dict[str, ImageProfile] = {}
    # if container and container.profile_json:
    #     profiles[payload.image_name] = ImageProfile.from_dict(container.profile_json)
    # elif PROFILE_PATH.exists():
    #     profiles = BehavioralProfiler.load(PROFILE_PATH)


    # Find the exact container, not just another container
    # running the same image.
    container = (
        db.query(ContainerModel)
        .filter(ContainerModel.container_id == payload.container_id)
        .first()
    )

    profiles: Dict[str, ImageProfile] = {}
    file_profiles = (
        BehavioralProfiler.load(PROFILE_PATH)
        if PROFILE_PATH.exists()
        else {}
    )

    profile = file_profiles.get(payload.image_name)

    # Automatically register previously unknown containers.
    if container is None:
        profile_json = profile.to_dict() if profile else {}

        container = ContainerModel(
            container_id=payload.container_id,
            container_name=payload.container_id[:128],
            image_name=payload.image_name,
            status="MONITORED",
            profile_json=profile_json,
            convergence_status=(
                profile.convergence.converged if profile else False
            ),
            updated_at=utcnow(),
        )
        db.add(container)
        db.flush()

    # Use the registered container's learned profile.
    if container.profile_json:
        profiles[payload.image_name] = ImageProfile.from_dict(
            container.profile_json
        )
    elif profile:
        profiles[payload.image_name] = profile


    detector = DriftDetector(profiles=profiles)
    norm_ev = NormalizedEvent.from_dict(payload.model_dump())
    alerts = detector.evaluate(norm_ev)

    created_alerts: List[AlertOut] = []
    if alerts:
        # Persist only anomalous/high-value normalized event, never benign syscall floods
        ev_row = EventModel(**payload.model_dump())
        db.add(ev_row)
        for alert in alerts:
            a_row = AlertModel(
                timestamp=alert.timestamp,
                container_id=alert.container_id,
                image_name=alert.image_name,
                drift_type=alert.drift_type,
                severity=alert.severity,
                summary=alert.summary,
                evidence_json=alert.evidence,
                recommended_action=alert.recommended_action,
                containment_command=alert.containment_command,
                status="OPEN",
                detection_latency_ms=alert.detection_latency_ms,
            )
            db.add(a_row)
            db.flush()
            created_alerts.append(_alert_to_out(a_row))
        db.commit()

    return {"drift_detected": bool(created_alerts), "alerts": [a.model_dump() for a in created_alerts]}


@app.post("/api/containers/{container_id}/contain", response_model=ContainmentResponse)
def contain_container(
    container_id: str,
    payload: ContainmentRequest,
    db: Session = Depends(get_db),
) -> ContainmentResponse:
    """Human-in-the-loop containment endpoint (defaults to safe dry-run command generation)."""
    if not SAFE_DOCKER_ID_RE.match(container_id) or not SAFE_DOCKER_ID_RE.match(payload.network_name):
        raise HTTPException(status_code=400, detail="Invalid container_id or network_name format")

    if payload.action == "pause":
        cmd_parts = ["docker", "pause", container_id]
        new_status = "PAUSED"
    elif payload.action == "unpause":
        cmd_parts = ["docker", "unpause", container_id]
        new_status = "MONITORED"
    else:
        cmd_parts = ["docker", "network", "disconnect", payload.network_name, container_id]
        new_status = "ISOLATED"

    cmd_str = " ".join(cmd_parts)
    allow_exec = os.environ.get("ALLOW_DOCKER_ACTIONS", "false").lower() == "true"

    if not payload.execute or not allow_exec:
        return ContainmentResponse(
            container_id=container_id,
            action=payload.action,
            command=cmd_str,
            executed=False,
            dry_run=True,
            output="Dry-run mode: execute=true and ALLOW_DOCKER_ACTIONS=true required to run Docker CLI.",
        )

    try:
        proc = subprocess.run(cmd_parts, capture_output=True, text=True, check=True, timeout=10)
        container = (
            db.query(ContainerModel)
            .filter(ContainerModel.container_id == container_id)
            .first()
        )
        if container:
            container.status = new_status
            container.updated_at = utcnow()
            db.commit()
        return ContainmentResponse(
            container_id=container_id,
            action=payload.action,
            command=cmd_str,
            executed=True,
            dry_run=False,
            output=proc.stdout.strip() or "Containment action executed.",
        )
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        detail = getattr(exc, "stderr", None) or str(exc)
        raise HTTPException(status_code=500, detail=f"Docker containment failed: {detail}") from exc


@app.get("/api/stats")
def get_stats(db: Session = Depends(get_db)) -> Dict[str, Any]:
    total_containers = db.query(func.count(ContainerModel.id)).scalar() or 0
    converged_containers = (
        db.query(func.count(ContainerModel.id))
        .filter(ContainerModel.convergence_status.is_(True))
        .scalar()
        or 0
    )
    total_alerts = db.query(func.count(AlertModel.id)).scalar() or 0
    open_alerts = (
        db.query(func.count(AlertModel.id))
        .filter(AlertModel.status == "OPEN")
        .scalar()
        or 0
    )
    avg_latency = db.query(func.avg(AlertModel.detection_latency_ms)).scalar() or 0.0

    severity_rows = (
        db.query(AlertModel.severity, func.count(AlertModel.id))
        .group_by(AlertModel.severity)
        .all()
    )
    drift_rows = (
        db.query(AlertModel.drift_type, func.count(AlertModel.id))
        .group_by(AlertModel.drift_type)
        .all()
    )
    return {
        "total_containers": total_containers,
        "converged_containers": converged_containers,
        "total_alerts": total_alerts,
        "open_alerts": open_alerts,
        "avg_detection_latency_ms": round(float(avg_latency), 4),
        "by_severity": {sev: cnt for sev, cnt in severity_rows},
        "by_drift_type": {dt: cnt for dt, cnt in drift_rows},
    }


@app.get("/api/benchmarks")
def get_benchmarks() -> Dict[str, Any]:
    if not BENCHMARK_JSON_PATH.exists():
        return {"available": False, "detail": "Run scripts/benchmark.py to generate benchmark metrics."}
    return {"available": True, **json.loads(BENCHMARK_JSON_PATH.read_text(encoding="utf-8"))}
