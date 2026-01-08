import React from "react";
import { Routes, Route, Link } from "react-router-dom";
import SearchPage from "./pages/SearchPage.jsx";
import AssetPage from "./pages/AssetPage.jsx";
import ScannerPage from "./pages/ScannerPage";

export default function App() {
  return (
    <div style={{ fontFamily: "system-ui, Arial", padding: 16, maxWidth: 1100, margin: "0 auto" }}>
      <header style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 16 }}>
        <Link to="/" style={{ textDecoration: "none", color: "inherit" }}>
          <h2 style={{ margin: 0 }}>Seer</h2>
        </Link>
        <Link to="/scanner">Scanner</Link>
        <div style={{ opacity: 0.7 }}>Scan → Store → Search</div>
      </header>

      <Routes>
        <Route path="/" element={<SearchPage />} />
        <Route path="/assets/:assetId" element={<AssetPage />} />
        <Route path="/scanner" element={<ScannerPage />} />
      </Routes>
    </div>
  );
}
