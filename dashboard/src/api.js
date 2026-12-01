const API_BASE = import.meta.env.VITE_API_BASE || "";

async function request(path, options = {}) {
  const resp = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  if (!resp.ok) {
    const text = await resp.text();
    throw new Error(`HTTP ${resp.status}: ${text}`);
  }
  return resp.json();
}

export const api = {
  health: () => request("/health"),
  getStats: () => request("/api/stats"),
  getContainers: () => request("/api/containers"),
  syncProfiles: () => request("/api/profiles/sync", { method: "POST" }),
  getAlerts: (params = {}) => {
    const qs = new URLSearchParams();
    if (params.severity) qs.set("severity", params.severity);
    if (params.status) qs.set("status", params.status);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request(`/api/alerts${suffix}`);
  },
  updateAlertStatus: (id, status) =>
    request(`/api/alerts/${id}/status`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),
  containContainer: (containerId, payload) =>
    request(`/api/containers/${containerId}/contain`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getBenchmarks: () => request("/api/benchmarks"),
};
