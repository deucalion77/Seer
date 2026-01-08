import React, { useMemo, useState } from "react";
import { api } from "../lib/api.js";

export default function ScanPanel({ defaultTarget = "", onDone }) {
  const [target, setTarget] = useState(defaultTarget);
  const [mode, setMode] = useState("quick");
  const [opts, setOpts] = useState({ port_scan: true, http: true, tls: true, ssh: true });

  const [scanId, setScanId] = useState(null);
  const [status, setStatus] = useState(null);
  const [error, setError] = useState(null);
  const [result, setResult] = useState(null);

  const payload = useMemo(() => ({
    target,
    mode,
    options: opts,
    max_ports: mode === "silent" ? 50 : 100,
    concurrency: mode === "silent" ? 40 : 80,
    timeout_s: mode === "silent" ? 2.0 : 1.5,
  }), [target, mode, opts]);

  async function start() {
    setError(null);
    setResult(null);
    setStatus("starting");
    try {
      const r = await api.startScan(payload);
      setScanId(r.scan_id);
      setStatus("running");
      poll(r.scan_id);
    } catch (e) {
      setStatus("error");
      setError(String(e.message || e));
    }
  }

  async function poll(id) {
    let attempts = 0;
    const maxAttempts = 120; // ~60s at 500ms
    while (attempts < maxAttempts) {
      attempts += 1;
      try {
        const s = await api.getScan(id);
        setStatus(s.status);
        if (s.status === "done") {
          setResult(s.result);
          onDone?.(s.result);
          return;
        }
        if (s.status === "error") {
          setError(s.error || "Scan failed");
          return;
        }
      } catch (e) {
        setError(String(e.message || e));
        return;
      }
      await new Promise((r) => setTimeout(r, 500));
    }
    setError("Scan timed out in UI polling.");
  }

  return (
    <div style={{ border: "1px solid #3333", borderRadius: 12, padding: 12, marginTop: 12 }}>
      <h3 style={{ marginTop: 0 }}>Scan</h3>

      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
        <input
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder="IP / domain / URL (e.g., 192.168.1.1)"
          style={{ padding: 10, borderRadius: 10, border: "1px solid #3333", minWidth: 320 }}
        />

        <select value={mode} onChange={(e) => setMode(e.target.value)} style={{ padding: 10, borderRadius: 10 }}>
          <option value="silent">Silent</option>
          <option value="quick">Quick</option>
        </select>

        <button
          onClick={start}
          disabled={!target || status === "running" || status === "starting"}
          style={{ padding: "10px 14px", borderRadius: 10, border: "1px solid #3333", cursor: "pointer" }}
        >
          {status === "running" || status === "starting" ? "Scanning..." : "Start scan"}
        </button>
      </div>

      <div style={{ display: "flex", gap: 12, marginTop: 10, flexWrap: "wrap" }}>
        {Object.keys(opts).map((k) => (
          <label key={k} style={{ display: "flex", gap: 6, alignItems: "center" }}>
            <input
              type="checkbox"
              checked={opts[k]}
              onChange={(e) => setOpts((p) => ({ ...p, [k]: e.target.checked }))}
            />
            {k}
          </label>
        ))}
      </div>

      {scanId && <div style={{ marginTop: 10, opacity: 0.75 }}>scan_id: {scanId}</div>}
      {error && <div style={{ marginTop: 10, color: "crimson" }}>{error}</div>}

      {result && (
        <div style={{ marginTop: 12, borderTop: "1px solid #3332", paddingTop: 12 }}>
          <div><b>Asset:</b> {result.asset_id}</div>
          <div><b>Open ports:</b> {(result.open_ports || []).join(", ") || "-"}</div>
          <div style={{ marginTop: 8 }}>
            <b>Services:</b>
            <ul>
              {(result.services || []).map((s) => (
                <li key={s.service_id}>
                  {s.proto}/{s.port} — {s.service_guess || "unknown"}
                  {s.http?.server ? ` — ${s.http.server}` : ""}
                  {s.http?.title ? ` — "${s.http.title}"` : ""}
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}
