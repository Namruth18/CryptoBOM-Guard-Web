import React, { useState } from "react";
import ScanLauncher from "./components/ScanLauncher.jsx";
import Dashboard from "./components/Dashboard.jsx";
import Remediation from "./components/Remediation.jsx";
import CbomViewer from "./components/CbomViewer.jsx";
import History from "./components/History.jsx";
import { getText } from "./api.js";

const TABS = [
  ["scan", "1. Live Scanner"],
  ["dash", "2. Crypto-Agility Dashboard"],
  ["fix", "3. Remediation & CI/CD"],
  ["cbom", "4. CycloneDX CBOM"],
  ["history", "5. History & Compare"],
];

export default function App() {
  const [tab, setTab] = useState("scan");
  const [result, setResult] = useState(null);
  const score = result?.summary?.quantum_readiness_score;
  const scoreColor = score == null ? "#fff" : score >= 75 ? "#7fe0b0" : score >= 45 ? "#ffd479" : "#ff9a92";

  async function openScan(scanId) {
    const scan = await getText(`/api/scan/${encodeURIComponent(scanId)}`);
    setResult(scan);
    setTab("dash");
  }

  return (
    <>
      <header className="top">
        <div>
          <h1>CryptoBOM-Guard</h1>
          <div className="sub">Cryptographic inventory and post-quantum readiness</div>
        </div>
        <div className="score-pill" title="Average readiness across unique cryptographic assets, 0-100">
          <span className="sub">Quantum Readiness</span>
          <b style={{ color: scoreColor }}>{score == null ? "–" : score}</b>
        </div>
      </header>
      <nav className="tabs" role="tablist">
        {TABS.map(([id, label]) => (
          <button key={id} role="tab" aria-selected={tab === id} onClick={() => setTab(id)}>{label}</button>
        ))}
      </nav>
      <main>
        {tab === "scan" && <ScanLauncher onResult={(r) => { setResult(r); setTab("dash"); }} />}
        {tab === "dash" && <Dashboard result={result} goScan={() => setTab("scan")} />}
        {tab === "fix" && <Remediation result={result} />}
        {tab === "cbom" && <CbomViewer result={result} />}
        {tab === "history" && <History onOpen={openScan} />}
      </main>
    </>
  );
}
