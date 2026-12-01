-- Phase 4 PostgreSQL Schema: 3 clean tables
-- Raw syscall floods are filtered in memory by telemetry/normalizer.py and engine/detector.py;
-- only learned container profiles, high-value normalized events, and drift alerts are persisted.

CREATE TABLE IF NOT EXISTS containers (
    id SERIAL PRIMARY KEY,
    container_id VARCHAR(64) UNIQUE NOT NULL,
    container_name VARCHAR(128) NOT NULL,
    image_name VARCHAR(255) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'MONITORED',
    profile_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    convergence_status BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_containers_image_name ON containers (image_name);

CREATE TABLE IF NOT EXISTS events (
    id SERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,
    container_id VARCHAR(64) NOT NULL,
    image_name VARCHAR(255) NOT NULL,
    event_type VARCHAR(32) NOT NULL,
    pid INTEGER NOT NULL,
    ppid INTEGER NOT NULL,
    process_name VARCHAR(128) NOT NULL,
    parent_process VARCHAR(128) NOT NULL,
    executable_path TEXT,
    file_path TEXT,
    dest_ip VARCHAR(64),
    dest_port INTEGER,
    uid INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_events_container_ts ON events (container_id, timestamp DESC);

CREATE TABLE IF NOT EXISTS alerts (
    id SERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,
    container_id VARCHAR(64) NOT NULL,
    image_name VARCHAR(255) NOT NULL,
    drift_type VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    summary TEXT NOT NULL,
    evidence_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    recommended_action TEXT NOT NULL,
    containment_command TEXT NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'OPEN',
    detection_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alerts_status_ts ON alerts (status, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_container ON alerts (container_id);
