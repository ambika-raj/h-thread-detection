import React, { useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Box,
  CheckCircle2,
  PauseCircle,
  RefreshCw,
  Shield,
  ShieldAlert,
  Terminal,
  WifiOff,
} from "lucide-react";
import { api } from "./api.js";

const PREVIEW_CONTAINERS = [
  {
    id: 1,
    container_id: "a1b2c3d4e5f6",
    container_name: "target_nginx",
    image_name: "nginx:alpine",
    status: "MONITORED",
    convergence_status: true,
    profile_json: {
      allowed_process_edges: [
        { parent: "docker-entrypoint", process: "nginx", executable: "/usr/sbin/nginx" },
        { parent: "nginx", process: "nginx", executable: "/usr/sbin/nginx" },
      ],
      allowed_file_prefixes: ["/etc/nginx/*", "/var/log/nginx/*"],
      allowed_network_destinations: [{ cidr: "172.18.0.0/16", port: 5000 }],
    },
  },
  {
    id: 2,
    container_id: "b2c3d4e5f6a1",
    container_name: "target_flask",
    image_name: "testbed-flask_api:latest",
    status: "MONITORED",
    convergence_status: true,
    profile_json: {
      allowed_process_edges: [
        { parent: "containerd-shim", process: "python3", executable: "/usr/local/bin/python3" },
      ],
      allowed_file_prefixes: ["/app/*", "/usr/local/lib/python3.11/*"],
      allowed_network_destinations: [{ cidr: "172.18.0.0/16", port: 5432 }],
    },
  },
  {
    id: 3,
    container_id: "c3d4e5f6a1b2",
    container_name: "target_postgres",
    image_name: "postgres:16-alpine",
    status: "MONITORED",
    convergence_status: true,
    profile_json: {
      allowed_process_edges: [
        { parent: "docker-entrypoint", process: "postgres", executable: "/usr/local/bin/postgres" },
        { parent: "postgres", process: "postgres", executable: "/usr/local/bin/postgres" },
      ],
      allowed_file_prefixes: ["/var/lib/postgresql/data/*"],
      allowed_network_destinations: [],
    },
  },
];

const PREVIEW_ALERTS = [
  {
    id: 1,
    timestamp: "2026-11-23T15:00:20Z",
    container_id: "b2c3d4e5f6a1",
    image_name: "testbed-flask_api:latest",
    drift_type: "EXECUTABLE_PATH_DRIFT",
    severity: "CRITICAL",
    summary: "Untrusted executable launched from scratch directory: /tmp/payload",
    evidence: { parent_process: "python3", process_name: "payload", executable_path: "/tmp/payload" },
    recommended_action: "Pause container immediately to freeze suspicious execution and preserve forensic state.",
    containment_command: "docker pause b2c3d4e5f6a1",
    status: "OPEN",
    detection_latency_ms: 0.042,
  },
  {
    id: 2,
    timestamp: "2026-11-23T15:00:40Z",
    container_id: "c3d4e5f6a1b2",
    image_name: "postgres:16-alpine",
    drift_type: "NETWORK_EGRESS_DRIFT",
    severity: "CRITICAL",
    summary: "Unseen outbound connection from postgres to 198.51.100.42:4444",
    evidence: { process_name: "postgres", dest_ip: "198.51.100.42", dest_port: 4444, external_ip: true },
    recommended_action: "Isolate container network access before killing to stop exfiltration.",
    containment_command: "docker network disconnect testbed_app_net c3d4e5f6a1b2",
    status: "OPEN",
    detection_latency_ms: 0.068,
  },
];

export default function App() {
  const [activeTab, setActiveTab] = useState("alerts");
  const [backendOnline, setBackendOnline] = useState(false);
  const [stats, setStats] = useState(null);
  const [containers, setContainers] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [benchmarks, setBenchmarks] = useState(null);
  const [severityFilter, setSeverityFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [containmentModal, setContainmentModal] = useState(null);
  const [containmentResult, setContainmentResult] = useState(null);
  const [loading, setLoading] = useState(true);

  async function refreshAll() {
    setLoading(true);
    try {
      await api.health();
      const [s, c, a, b] = await Promise.all([
        api.getStats(),
        api.getContainers(),
        api.getAlerts({ severity: severityFilter, status: statusFilter }),
        api.getBenchmarks(),
      ]);
      setBackendOnline(true);
      setStats(s);
      setContainers(c);
      setAlerts(a);
      setBenchmarks(b);
    } catch {
      setBackendOnline(false);
      setContainers(PREVIEW_CONTAINERS);
      setAlerts(PREVIEW_ALERTS);
      setStats({
        total_containers: PREVIEW_CONTAINERS.length,
        converged_containers: PREVIEW_CONTAINERS.length,
        total_alerts: PREVIEW_ALERTS.length,
        open_alerts: PREVIEW_ALERTS.length,
        avg_detection_latency_ms: 0.055,
      });
      setBenchmarks({ available: false });
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    refreshAll();
  }, [severityFilter, statusFilter]);

  async function handleAlertStatus(id, status) {
    if (!backendOnline) {
      setAlerts((prev) => prev.map((a) => (a.id === id ? { ...a, status } : a)));
      return;
    }
    await api.updateAlertStatus(id, status);
    refreshAll();
  }

  async function handleContainment(execute) {
    if (!containmentModal) return;
    if (!backendOnline) {
      setContainmentResult({
        dry_run: true,
        executed: false,
        command: containmentModal.command,
        output: "Backend offline (preview mode). Start FastAPI on port 8000 to issue containment.",
      });
      return;
    }
    try {
      const res = await api.containContainer(containmentModal.container_id, {
        action: containmentModal.action,
        network_name: "testbed_app_net",
        execute,
      });
      setContainmentResult(res);
      refreshAll();
    } catch (err) {
      setContainmentResult({ dry_run: !execute, executed: false, command: containmentModal.command, output: err.message });
    }
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <h1>
            <Shield size={22} color="#38bdf8" />
            Container Drift Detector
          </h1>
          <p>Image-Scoped Behavioral Profiling &amp; Deterministic Runtime Drift Detection</p>
        </div>
        <div className="toolbar">
          <span className={`pill ${backendOnline ? "live" : "offline"}`}>
            <Activity size={14} />
            {backendOnline ? "Backend Connected (Live)" : "Backend Offline (Preview Data)"}
          </span>
          {backendOnline && (
            <button
              className="btn"
              onClick={async () => {
                await api.syncProfiles();
                refreshAll();
              }}
            >
              Sync profile.json
            </button>
          )}
          <button className="btn btn-primary" onClick={refreshAll}>
            <RefreshCw size={14} />
            {loading ? "Refreshing..." : "Refresh"}
          </button>
        </div>
      </header>

      {!backendOnline && (
        <div className="banner">
          FastAPI backend is not reachable at <code>/api</code>. Showing static preview fixtures — start{" "}
          <code>uvicorn backend.main:app --port 8000</code> to stream live PostgreSQL telemetry and alerts.
        </div>
      )}

      <section className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Monitored Containers</div>
          <div className="kpi-value">{stats?.total_containers ?? 0}</div>
          <div className="kpi-sub">{stats?.converged_containers ?? 0} profiles converged</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Open Drift Alerts</div>
          <div className="kpi-value" style={{ color: stats?.open_alerts ? "#fca5a5" : "#86efac" }}>
            {stats?.open_alerts ?? 0}
          </div>
          <div className="kpi-sub">{stats?.total_alerts ?? 0} total alerts recorded</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Mean Detection Latency</div>
          <div className="kpi-value">{stats?.avg_detection_latency_ms ?? 0} ms</div>
          <div className="kpi-sub">O(1) deterministic set/prefix lookup</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Response Policy</div>
          <div className="kpi-value" style={{ fontSize: "1.15rem", paddingTop: 6 }}>
            Isolate Before Kill
          </div>
          <div className="kpi-sub">Human-in-the-loop containment</div>
        </div>
      </section>

      <nav className="tabs">
        <button className={`tab-btn ${activeTab === "alerts" ? "active" : ""}`} onClick={() => setActiveTab("alerts")}>
          <ShieldAlert size={16} />
          Live Alert Feed ({alerts.length})
        </button>
        <button
          className={`tab-btn ${activeTab === "containers" ? "active" : ""}`}
          onClick={() => setActiveTab("containers")}
        >
          <Box size={16} />
          Containers &amp; Learned Profiles ({containers.length})
        </button>
        <button
          className={`tab-btn ${activeTab === "benchmarks" ? "active" : ""}`}
          onClick={() => setActiveTab("benchmarks")}
        >
          <BarChart3 size={16} />
          Falco vs. Drift Benchmarks
        </button>
      </nav>

      {activeTab === "alerts" && (
        <section className="panel">
          <div className="panel-header">
            <h2>Runtime Drift Alerts &amp; Forensic Evidence</h2>
            <div style={{ display: "flex", gap: 8 }}>
              <select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
                <option value="">All Severities</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
              </select>
              <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
                <option value="">All Statuses</option>
                <option value="OPEN">OPEN</option>
                <option value="ACKNOWLEDGED">ACKNOWLEDGED</option>
                <option value="ISOLATED">ISOLATED</option>
                <option value="RESOLVED">RESOLVED</option>
              </select>
            </div>
          </div>

          {alerts.length === 0 ? (
            <p style={{ color: "var(--muted)" }}>No drift alerts match the current filter.</p>
          ) : (
            <div className="alert-list">
              {alerts.map((alert) => (
                <div key={alert.id} className="alert-card">
                  <div className="alert-top">
                    <div className="alert-meta">
                      <span className={`badge sev-${alert.severity}`}>{alert.severity}</span>
                      <span className="badge status-MONITORED">{alert.drift_type}</span>
                      <span className={`badge status-${alert.status}`}>{alert.status}</span>
                      <span className="mono" style={{ color: "var(--muted)" }}>
                        {alert.image_name} ({alert.container_id})
                      </span>
                    </div>
                    <span className="mono" style={{ color: "var(--muted)" }}>
                      {alert.timestamp} · {alert.detection_latency_ms} ms
                    </span>
                  </div>

                  <p style={{ margin: "10px 0 6px", fontWeight: 600 }}>{alert.summary}</p>
                  <p style={{ margin: "0 0 8px", color: "var(--muted)", fontSize: "0.85rem" }}>
                    {alert.recommended_action}
                  </p>

                  <div className="code-box">{JSON.stringify(alert.evidence, null, 2)}</div>

                  <div
                    style={{
                      marginTop: 12,
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      flexWrap: "wrap",
                      gap: 10,
                    }}
                  >
                    <span className="mono" style={{ color: "#7dd3fc" }}>
                      <Terminal size={13} style={{ verticalAlign: "middle", marginRight: 6 }} />
                      {alert.containment_command}
                    </span>
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                      <button
                        className="btn btn-warn"
                        onClick={() => {
                          setContainmentResult(null);
                          setContainmentModal({
                            container_id: alert.container_id,
                            action: alert.drift_type === "NETWORK_EGRESS_DRIFT" ? "isolate_network" : "pause",
                            command: alert.containment_command,
                          });
                        }}
                      >
                        <PauseCircle size={14} />
                        Contain / Isolate
                      </button>
                      <button className="btn" onClick={() => handleAlertStatus(alert.id, "ACKNOWLEDGED")}>
                        Acknowledge
                      </button>
                      <button className="btn btn-primary" onClick={() => handleAlertStatus(alert.id, "RESOLVED")}>
                        <CheckCircle2 size={14} />
                        Resolve
                      </button>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {activeTab === "containers" && (
        <section className="grid-3">
          {containers.map((c) => {
            const prof = c.profile_json || {};
            const edges = prof.allowed_process_edges || [];
            const files = prof.allowed_file_prefixes || [];
            const nets = prof.allowed_network_destinations || [];
            return (
              <div key={c.container_id} className="panel" style={{ marginBottom: 0 }}>
                <div className="panel-header" style={{ marginBottom: 10 }}>
                  <div>
                    <h2 style={{ fontSize: "1rem" }}>{c.container_name}</h2>
                    <div className="mono" style={{ color: "var(--muted)" }}>
                      {c.image_name} · {c.container_id}
                    </div>
                  </div>
                  <span className={`badge ${c.convergence_status ? "status-CONVERGED" : "status-ISOLATED"}`}>
                    {c.convergence_status ? "CONVERGED" : "LEARNING"}
                  </span>
                </div>

                <div style={{ fontSize: "0.82rem", color: "var(--muted)", marginTop: 10 }}>
                  Allowed Process Lineage ({edges.length})
                </div>
                <div className="list-chips">
                  {edges.map((e, i) => (
                    <span key={i} className="chip">
                      {e.parent} → {e.process}
                    </span>
                  ))}
                </div>

                <div style={{ fontSize: "0.82rem", color: "var(--muted)", marginTop: 12 }}>
                  Allowed File Prefixes ({files.length})
                </div>
                <div className="list-chips">
                  {files.map((f, i) => (
                    <span key={i} className="chip">
                      {f}
                    </span>
                  ))}
                </div>

                <div style={{ fontSize: "0.82rem", color: "var(--muted)", marginTop: 12 }}>
                  Allowed Network Egress ({nets.length})
                </div>
                <div className="list-chips">
                  {nets.length === 0 ? (
                    <span className="chip">None (zero outbound allowed)</span>
                  ) : (
                    nets.map((n, i) => (
                      <span key={i} className="chip">
                        {n.cidr}:{n.port}
                      </span>
                    ))
                  )}
                </div>

                <div style={{ display: "flex", gap: 8, marginTop: 16 }}>
                  <button
                    className="btn btn-warn"
                    onClick={() => {
                      setContainmentResult(null);
                      setContainmentModal({
                        container_id: c.container_id,
                        action: "pause",
                        command: `docker pause ${c.container_id}`,
                      });
                    }}
                  >
                    <PauseCircle size={14} />
                    Pause
                  </button>
                  <button
                    className="btn btn-danger"
                    onClick={() => {
                      setContainmentResult(null);
                      setContainmentModal({
                        container_id: c.container_id,
                        action: "isolate_network",
                        command: `docker network disconnect testbed_app_net ${c.container_id}`,
                      });
                    }}
                  >
                    <WifiOff size={14} />
                    Isolate Net
                  </button>
                </div>
              </div>
            );
          })}
        </section>
      )}

      {activeTab === "benchmarks" && (
        <section className="panel">
          <div className="panel-header">
            <h2>Controlled Evaluation: Behavioral Drift Detector vs. Falco (Default Rules)</h2>
          </div>
          {!benchmarks?.available ? (
            <p style={{ color: "var(--muted)" }}>
              No benchmark file found yet. Run <code>python -m scripts.benchmark</code> to generate{" "}
              <code>results/benchmark_summary.json</code> and CSV reports.
            </p>
          ) : (
            <>
              <table>
                <thead>
                  <tr>
                    <th>System</th>
                    <th>Precision</th>
                    <th>Recall</th>
                    <th>F1-Score</th>
                    <th>False Positive Rate</th>
                    <th>Mean Latency (ms)</th>
                    <th>Peak RSS (MB)</th>
                  </tr>
                </thead>
                <tbody>
                  {["drift_detector", "falco_baseline"].map((key) => {
                    const row = benchmarks.systems?.[key];
                    if (!row) return null;
                    return (
                      <tr key={key}>
                        <td style={{ fontWeight: 700 }}>{row.label}</td>
                        <td>{(row.precision * 100).toFixed(1)}%</td>
                        <td>{(row.recall * 100).toFixed(1)}%</td>
                        <td>{(row.f1_score * 100).toFixed(1)}%</td>
                        <td>{(row.fpr * 100).toFixed(2)}%</td>
                        <td>{row.mean_latency_ms}</td>
                        <td>{row.peak_rss_mb ?? "N/A"}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>

              <h3 style={{ marginTop: 22, fontSize: "0.95rem" }}>Per-Scenario Detection Matrix</h3>
              <table>
                <thead>
                  <tr>
                    <th>Attack Scenario</th>
                    <th>Drift Detector</th>
                    <th>Falco Baseline</th>
                    <th>Notes</th>
                  </tr>
                </thead>
                <tbody>
                  {(benchmarks.per_scenario || []).map((item, idx) => (
                    <tr key={idx}>
                      <td className="mono">{item.scenario}</td>
                      <td>
                        <span className={`badge ${item.drift_detected ? "status-CONVERGED" : "status-OPEN"}`}>
                          {item.drift_detected ? "DETECTED" : "MISSED"}
                        </span>
                      </td>
                      <td>
                        <span className={`badge ${item.falco_detected ? "status-CONVERGED" : "status-OPEN"}`}>
                          {item.falco_detected ? "DETECTED" : "MISSED"}
                        </span>
                      </td>
                      <td style={{ color: "var(--muted)" }}>{item.note}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          )}
        </section>
      )}

      {containmentModal && (
        <div className="modal-backdrop" onClick={() => setContainmentModal(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h2 style={{ marginTop: 0, display: "flex", alignItems: "center", gap: 8 }}>
              <AlertTriangle size={20} color="#f59e0b" />
              Human-in-the-Loop Containment
            </h2>
            <p style={{ color: "var(--muted)", fontSize: "0.9rem" }}>
              Industry best practice: isolate or pause the container to halt spread while preserving memory and logs for
              forensics.
            </p>
            <div className="code-box">{containmentModal.command}</div>
            {containmentResult && (
              <div className="code-box" style={{ borderColor: "rgba(56,189,248,0.45)", marginTop: 12 }}>
                {containmentResult.output}
              </div>
            )}
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 10, marginTop: 18 }}>
              <button className="btn" onClick={() => setContainmentModal(null)}>
                Close
              </button>
              <button className="btn btn-primary" onClick={() => handleContainment(false)}>
                Preview Dry-Run
              </button>
              <button className="btn btn-danger" onClick={() => handleContainment(true)}>
                Execute Containment
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
