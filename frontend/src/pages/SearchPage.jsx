import React, { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../lib/api.js";
import ScanPanel from "../components/ScanPanel.jsx";

export default function SearchPage() {
  const [q, setQ] = useState("");
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState(null);
  const [results, setResults] = useState([]);

  async function runSearch() {
    setErr(null);
    setLoading(true);
    try {
      const r = await api.search(q.trim());
      setResults(r.results || []);
    } catch (e) {
      setErr(String(e.message || e));
    } finally {
      setLoading(false);
    }
  }

  return (
    <div>
      <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
        <input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && runSearch()}
          placeholder="Search IP / hostname / CVE / banner…"
          style={{ padding: 12, borderRadius: 12, border: "1px solid #3333", minWidth: 360 }}
        />
        <button
          onClick={runSearch}
          disabled={!q.trim() || loading}
          style={{ padding: "12px 16px", borderRadius: 12, border: "1px solid #3333", cursor: "pointer" }}
        >
          {loading ? "Searching..." : "Search"}
        </button>
      </div>

      {err && <div style={{ marginTop: 10, color: "crimson" }}>{err}</div>}

      <div style={{ marginTop: 16 }}>
        <h3>Results</h3>
        {results.length === 0 ? (
          <div style={{ opacity: 0.7 }}>No results yet. Run a scan, then search.</div>
        ) : (
          <div style={{ display: "grid", gap: 10 }}>
            {results.map((a) => (
              <div key={a._id || a.asset_id} style={{ border: "1px solid #3333", borderRadius: 12, padding: 12 }}>
                <div style={{ display: "flex", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                  <div>
                    <div style={{ fontSize: 16, fontWeight: 700 }}>
                      <Link to={`/assets/${encodeURIComponent(a.asset_id)}`} style={{ color: "inherit" }}>
                        {a.ip || a.asset_id}
                      </Link>
                    </div>
                    <div style={{ opacity: 0.8 }}>
                      {a.device_type ? `device: ${a.device_type}` : "device: -"}{" "}
                      • ports: {(a.open_ports || []).join(", ") || "-"}
                    </div>
                  </div>
                  <div style={{ textAlign: "right", opacity: 0.8 }}>
                    <div>risk: {a.risk_level || "info"} ({a.risk_score ?? 0})</div>
                    <div style={{ fontSize: 12 }}>last_seen: {a.last_seen || "-"}</div>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <ScanPanel
        defaultTarget=""
        onDone={(r) => {
          // auto-fill search and refresh results after scan
          if (r?.asset_id) {
            setQ(r.asset_id);
            setTimeout(() => runSearch(), 250);
          }
        }}
      />
    </div>
  );
}
