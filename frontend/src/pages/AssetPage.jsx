import React, { useEffect, useState } from "react";
import { useParams, Link } from "react-router-dom";
import { api } from "../lib/api.js";
import ScanPanel from "../components/ScanPanel.jsx";

export default function AssetPage() {
  const { assetId } = useParams();
  const [asset, setAsset] = useState(null);
  const [err, setErr] = useState(null);
  const [loading, setLoading] = useState(true);

  async function load() {
    setErr(null);
    setLoading(true);
    try {
      const a = await api.getAsset(assetId);
      setAsset(a);
    } catch (e) {
      setErr(String(e.message || e));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, [assetId]);

  return (
    <div>
      <div style={{ marginBottom: 10 }}>
        <Link to="/" style={{ opacity: 0.8 }}>← Back</Link>
      </div>

      {loading && <div>Loading…</div>}
      {err && <div style={{ color: "crimson" }}>{err}</div>}

      {asset && (
        <div style={{ border: "1px solid #3333", borderRadius: 12, padding: 12 }}>
          <div style={{ display: "flex", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
            <div>
              <h2 style={{ margin: "0 0 6px 0" }}>{asset.ip || asset.asset_id}</h2>
              <div style={{ opacity: 0.8 }}>
                device: {asset.device_type || "-"} • ports: {(asset.open_ports || []).join(", ") || "-"}
              </div>
            </div>
            <div style={{ textAlign: "right", opacity: 0.85 }}>
              <div>first_seen: {asset.first_seen || "-"}</div>
              <div>last_seen: {asset.last_seen || "-"}</div>
            </div>
          </div>

          <h3 style={{ marginTop: 16 }}>Services</h3>
          {(asset.services || []).length === 0 ? (
            <div style={{ opacity: 0.7 }}>No services recorded.</div>
          ) : (
            <div style={{ display: "grid", gap: 8 }}>
              {asset.services.map((s) => (
                <div key={s.service_id} style={{ border: "1px solid #3332", borderRadius: 12, padding: 10 }}>
                  <div style={{ fontWeight: 700 }}>
                    {s.proto}/{s.port} — {s.service_guess || "unknown"}
                  </div>
                  {s.http && (
                    <div style={{ opacity: 0.85, marginTop: 4 }}>
                      HTTP: {s.http.status ?? "-"} • Server: {s.http.server || "-"} • Title: {s.http.title || "-"}
                    </div>
                  )}
                  {s.tls && (
                    <div style={{ opacity: 0.85, marginTop: 4 }}>
                      TLS: CN: {s.tls.cn || "-"} • Issuer: {s.tls.issuer || "-"} • Exp: {s.tls.not_after || "-"}
                    </div>
                  )}
                  {s.ssh && (
                    <div style={{ opacity: 0.85, marginTop: 4 }}>
                      SSH: {s.ssh.banner || "-"}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}

          <h3 style={{ marginTop: 16 }}>Findings</h3>
          {(asset.findings || []).length === 0 ? (
            <div style={{ opacity: 0.7 }}>No findings yet (we’ll add enrichment later).</div>
          ) : (
            <ul>
              {asset.findings.map((f) => (
                <li key={f.finding_id}>
                  [{f.severity}] {f.title || f.type} {f.cve_id ? `(${f.cve_id})` : ""}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      <ScanPanel
        defaultTarget={asset?.ip || assetId}
        onDone={() => load()}
      />
    </div>
  );
}
