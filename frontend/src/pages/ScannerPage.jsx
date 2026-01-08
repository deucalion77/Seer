import React, { useEffect, useRef, useState } from "react";
import { api } from "../lib/api";
import "./scanner.css";

function fmtTime(iso) {
  if (!iso) return "-";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export default function ScannerPage() {
  const [target, setTarget] = useState("");
  const [mode, setMode] = useState("silent");

  const [scanId, setScanId] = useState(null);
  const [session, setSession] = useState(null);
  const [results, setResults] = useState([]);
  const [err, setErr] = useState(null);

  const pollingRef = useRef(null);

  async function startScan() {
    setErr(null);
    setSession(null);
    setResults([]);
    setScanId(null);

    try {
      const res = await api.startRangeScan({
        target,
        mode,
        options: { http: true, tls: true, ssh: true }
      });
      setScanId(res.scan_id);
    } catch (e) {
      setErr(String(e.message || e));
    }
  }

  useEffect(() => {
    if (!scanId) return;

    pollingRef.current = setInterval(async () => {
      try {
        const s = await api.getScanSession(scanId);
        setSession(s);

        const r = await api.getScanResults(scanId);
        setResults(r.results || []);

        if (s.status === "done" || s.status === "error") {
          clearInterval(pollingRef.current);
        }
      } catch (e) {
        setErr(String(e.message || e));
        clearInterval(pollingRef.current);
      }
    }, 1000);

    return () => clearInterval(pollingRef.current);
  }, [scanId]);

  const ipsScanned = session?.ips_scanned ?? 0;
  const ipsTotal = session?.ips_total ?? 0;
  const portsChecked = session?.ports_checked ?? 0;
  const devicesFound = session?.devices_found ?? 0;

  const foundOnly = results.filter(r => (r.open_ports || []).length > 0);

  return (
    <div className="pageWrap">
      <div className="appLayout">
        {/* LEFT SIDEBAR - spans full height */}
        <div className="card sidebar">
          <div style={{ fontWeight: 800, marginBottom: 10 }}>MENU</div>

          <div className="sidebarItem sidebarItemActive">
            <span>Scanner</span>
            <span className="badge">Live</span>
          </div>

          <div className="sidebarItem">
            <span>Search in DB</span>
            <span className="badge">Soon</span>
          </div>

          <div className="sidebarItem">
            <span>Reporter</span>
            <span className="badge">Soon</span>
          </div>

          <div className="hr" />

          <div className="muted" style={{ fontSize: 12, lineHeight: 1.5 }}>
            Tip: max 256 IPs per scan.
            <br />
            Scan only assets you own or are authorized to test.
          </div>
        </div>

        {/* RIGHT CONTENT AREA - contains topbar and main content */}
        <div className="mainContent">
          {/* Top bar */}
          <div className="card topbar">
            <div className="topbarLeft">
              <span className="brandPill">Seer</span>
              <span className="muted">Scanner</span>
            </div>

            <div className="searchRow">
              <input
                className="input"
                placeholder="IP / range (192.168.1.1-192.168.1.100) / CIDR (192.168.1.0/24) / domain"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
              />
              <select
                className="btn"
                value={mode}
                onChange={(e) => setMode(e.target.value)}
              >
                <option value="silent">Silent</option>
                <option value="quick">Quick</option>
              </select>

              <button
                className="btn btnPrimary"
                onClick={startScan}
                disabled={!target}
              >
                Start Scan
              </button>
            </div>

            <div className="muted" style={{ textAlign: "right" }}>
              <div style={{ fontWeight: 700 }}>Hi</div>
              <div style={{ fontSize: 12 }}>Welcome back</div>
            </div>
          </div>

          {err && (
            <div className="card" style={{ marginTop: 12, borderColor: "rgba(255,0,0,0.25)" }}>
              <b style={{ color: "crimson" }}>Error:</b> {err}
            </div>
          )}

          {/* Content Grid */}
          <div className="contentGrid">
            {/* KPIs and Table */}
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              {/* KPIs */}
              <div className="kpiGrid">
                <div className="card">
                  <div className="kpiTitle">IPs Scanned</div>
                  <div className="kpiValue">{ipsScanned}/{ipsTotal || "-"}</div>
                  <div className="kpiSub">Progress for this scan</div>
                </div>

                <div className="card">
                  <div className="kpiTitle">Ports Checked</div>
                  <div className="kpiValue">{portsChecked}</div>
                  <div className="kpiSub">Approx. total probes</div>
                </div>

                <div className="card">
                  <div className="kpiTitle">Devices Found</div>
                  <div className="kpiValue">{devicesFound}</div>
                  <div className="kpiSub">Hosts with open ports</div>
                </div>

                <div className="card">
                  <div className="kpiTitle">Scan Status</div>
                  <div className="kpiValue">{session?.status || "idle"}</div>
                  <div className="kpiSub">{scanId ? `scan_id: ${scanId.slice(0, 8)}…` : "Start a scan"}</div>
                </div>
              </div>

              {/* Table */}
              <div className="card tableCard">
                <div className="tableHead">
                  <div>
                    <div style={{ fontWeight: 800 }}>Scan results</div>
                    <div className="muted" style={{ fontSize: 12 }}>
                      Showing devices found in this scan
                    </div>
                  </div>
                  <div className="muted" style={{ fontSize: 12 }}>
                    Rows: {foundOnly.length}
                  </div>
                </div>

                <div className="tableWrap">
                  <table className="table">
                    <thead>
                      <tr>
                        <th>IP</th>
                        <th>Device</th>
                        <th>Open ports</th>
                        <th>Services</th>
                        <th>Seen</th>
                      </tr>
                    </thead>
                    <tbody>
                      {foundOnly.length === 0 ? (
                        <tr>
                          <td colSpan="5" className="muted" style={{ padding: 14 }}>
                            No devices found yet. Start a scan to populate this table.
                          </td>
                        </tr>
                      ) : (
                        foundOnly.map((r) => (
                          <tr key={r.ip}>
                            <td style={{ fontWeight: 800 }}>{r.ip}</td>
                            <td>{r.device_type || "-"}</td>
                            <td>
                              <div className="rowPorts">
                                {(r.open_ports || []).map((p) => (
                                  <span className="portPill" key={p}>{p}</span>
                                ))}
                              </div>
                            </td>
                            <td className="muted">
                              {(r.services || []).map(s => `${s.proto}/${s.port}${s.service_guess ? ` ${s.service_guess}` : ""}`).join(", ")}
                            </td>
                            <td className="muted">{fmtTime(r.timestamp)}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>

            {/* Right panel */}
            <div className="card">
              <div className="rightPanelTitle">
                <div style={{ fontWeight: 800 }}>Scan information</div>
                <span className="badge">{session?.mode || mode}</span>
              </div>

              <div className="muted" style={{ fontSize: 13, lineHeight: 1.6 }}>
                <div><b>Status:</b> {session?.status || "idle"}</div>
                <div><b>Target:</b> {session?.requested_target || "-"}</div>
                <div><b>Start:</b> {fmtTime(session?.start_time)}</div>
                <div><b>End:</b> {fmtTime(session?.end_time)}</div>
              </div>

              <div className="hr" />

              <div className="muted" style={{ fontSize: 13 }}>
                <b>Coming next:</b>
                <ul>
                  <li>Vulnerability distribution donut</li>
                  <li>Geo map for public IPs</li>
                  <li>Advanced scan options drawer</li>
                </ul>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
