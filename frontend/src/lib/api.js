const API_BASE = import.meta.env.VITE_API_BASE || "http://localhost:8000";

async function http(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });

  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = { raw: text }; }

  if (!res.ok) {
    const msg = data?.detail ? JSON.stringify(data.detail) : (data?.error || res.statusText);
    throw new Error(msg);
  }
  return data;
}

export const api = {
  health: () => http("/api/v1/health"),
  search: (q) => http(`/api/v1/search?q=${encodeURIComponent(q)}`),
  getAsset: (assetId) => http(`/api/v1/assets/${encodeURIComponent(assetId)}`),
  startScan: (payload) => http("/api/v1/scan", { method: "POST", body: JSON.stringify(payload) }),
  getScan: (scanId) => http(`/api/v1/scan/${encodeURIComponent(scanId)}`),
  startRangeScan: (payload) =>
    http("/api/v1/scans", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  getScanSession: (scanId) =>
    http(`/api/v1/scans/${encodeURIComponent(scanId)}`),

  getScanResults: (scanId, onlyFound = true) =>
    http(`/api/v1/scans/${encodeURIComponent(scanId)}/results?size=200`)
};
