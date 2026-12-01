"""Database models and session management (PostgreSQL primary, SQLite fallback)."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Generator

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    Integer,
    JSON,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import Session, declarative_base, sessionmaker


DATABASE_URL = os.environ.get(
    "DATABASE_URL",
    "sqlite:///./drift_detector.db",
)

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, future=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ContainerModel(Base):
    __tablename__ = "containers"

    id = Column(Integer, primary_key=True, index=True)
    container_id = Column(String(64), unique=True, nullable=False, index=True)
    container_name = Column(String(128), nullable=False)
    image_name = Column(String(255), nullable=False, index=True)
    status = Column(String(32), nullable=False, default="MONITORED")
    profile_json = Column(JSON, nullable=False, default=dict)
    convergence_status = Column(Boolean, nullable=False, default=False)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class EventModel(Base):
    __tablename__ = "events"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(String(64), nullable=False)
    container_id = Column(String(64), nullable=False, index=True)
    image_name = Column(String(255), nullable=False)
    event_type = Column(String(32), nullable=False)
    pid = Column(Integer, nullable=False)
    ppid = Column(Integer, nullable=False)
    process_name = Column(String(128), nullable=False)
    parent_process = Column(String(128), nullable=False)
    executable_path = Column(Text, nullable=True)
    file_path = Column(Text, nullable=True)
    dest_ip = Column(String(64), nullable=True)
    dest_port = Column(Integer, nullable=True)
    uid = Column(Integer, nullable=False, default=0)


class AlertModel(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(String(64), nullable=False)
    container_id = Column(String(64), nullable=False, index=True)
    image_name = Column(String(255), nullable=False)
    drift_type = Column(String(64), nullable=False)
    severity = Column(String(16), nullable=False)
    summary = Column(Text, nullable=False)
    evidence_json = Column(JSON, nullable=False, default=dict)
    recommended_action = Column(Text, nullable=False)
    containment_command = Column(Text, nullable=False)
    status = Column(String(32), nullable=False, default="OPEN", index=True)
    detection_latency_ms = Column(Float, nullable=False, default=0.0)


def init_db() -> None:
    Base.metadata.create_all(bind=engine)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
