"""Pydantic API schemas for the FastAPI ingestion, triage, and containment service."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


AlertStatus = Literal["OPEN", "ACKNOWLEDGED", "ISOLATED", "RESOLVED", "FALSE_POSITIVE"]
ContainerStatus = Literal["LEARNING", "MONITORED", "ISOLATED", "PAUSED"]


class ContainerUpsert(BaseModel):
    container_id: str
    container_name: str
    image_name: str
    status: ContainerStatus = "MONITORED"
    profile_json: Dict[str, Any] = Field(default_factory=dict)
    convergence_status: bool = False


class ContainerOut(ContainerUpsert):
    id: int
    updated_at: str


class NormalizedEventIn(BaseModel):
    timestamp: str
    container_id: str
    image_name: str
    event_type: str
    pid: int
    ppid: int
    process_name: str
    parent_process: str
    executable_path: Optional[str] = None
    file_path: Optional[str] = None
    dest_ip: Optional[str] = None
    dest_port: Optional[int] = None
    uid: int = 0


class AlertIn(BaseModel):
    timestamp: str
    container_id: str
    image_name: str
    drift_type: str
    severity: str
    summary: str
    evidence: Dict[str, Any] = Field(default_factory=dict)
    recommended_action: str
    containment_command: str
    detection_latency_ms: float = 0.0
    status: AlertStatus = "OPEN"


class AlertOut(BaseModel):
    id: int
    timestamp: str
    container_id: str
    image_name: str
    drift_type: str
    severity: str
    summary: str
    evidence: Dict[str, Any]
    recommended_action: str
    containment_command: str
    status: AlertStatus
    detection_latency_ms: float


class AlertStatusPatch(BaseModel):
    status: AlertStatus


class ContainmentRequest(BaseModel):
    action: Literal["pause", "unpause", "isolate_network"] = "pause"
    network_name: str = "testbed_app_net"
    execute: bool = False


class ContainmentResponse(BaseModel):
    container_id: str
    action: str
    command: str
    executed: bool
    dry_run: bool
    output: str
