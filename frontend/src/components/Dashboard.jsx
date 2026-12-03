import React, { useMemo, useState } from "react";
import { SEVERITIES, SEV_COLOR } from "../api.js";
import DependencyGraph from "./DependencyGraph.jsx";

const LAYERS = [["source", "Source code"], ["binary", "Compiled binaries"], ["tls", "Live TLS"]];
const Sev = ({ s }) => <span className="sev" style={{ background: SEV_COLOR[s] }}>{s}</span>;

function Gauge({ score }) {
  const v = score ?? 0;
  const color = score == null ? "#aab6cf" : v >= 75 ? "var(--safe)" : v >= 45 ? "var(--med)" : "var(--crit)";
  return (
    <svg viewBox="0 0 160 96" width="100%" style={{ maxWidth: 220 }} role="img" aria-label={`Quantum readiness ${score ?? "unknown"} of 100`}>
      <path d="M 10 84 A 70 70 0 0 1 150 84" fill="none" stroke="#e3e8f0" strokeWidth="14" pathLength="100" />
      <path d="M 10 84 A 70 70 0 0 1 150 84" fill="none" stroke={color} strokeWidth="14" pathLength="100" strokeDasharray={`${v} 100`} />
      <text x="80" y="78" textAnchor="middle" fontSize="30" fontWeight="700" fill="var(--ink)">{score ?? "–"}</text>
    </svg>
  );
}

export default function Dashboard({ result, goScan }) {
  const [sev, setSev] = useState("ALL");
  const [layer, setLayer] = useState("ALL");
  const [q, setQ] = useState("");
  const rows = useMemo(() => {
    if (!result) return [];
    const ql = q.toLowerCase();
    const order = Object.fromEntries(SEVERITIES.map((s, i) => [s, i]));
    return result.findings
      .filter((f) => (sev === "ALL" || f.severity === sev) && (layer === "ALL" || f.layer === layer) &&
        (!ql || `${f.location} ${f.algorithm} ${f.evidence}`.toLowerCase().includes(ql)))
      .sort((a, b) => order[a.severity] - order[b.severity] || b.risk - a.risk);
  }, [result, sev, layer, q]);

  if (!result) return <div className="panel empty">No scan yet. <button className="btn small" onClick={goScan}>Start a scan</button></div>;
  const s = result.summary;
  const maxLayer = Math.max(1, ...LAYERS.map(([k]) => SEVERITIES.reduce((n, x) => n + s.layers[k][x], 0)));

  return (
    <>
      <div className="kpis">
        <div className="kpi"><Gauge score={s.quantum_readiness_score} /><div className="l">Quantum Readiness Score</div></div>
        <div className="kpi"><div className="v">{s.total_assets}</div><div className="l">Cryptographic assets ({s.total_findings} findings, {result.files_scanned} files)</div></div>
        <div className="kpi"><div className="v" style={{ color: "var(--crit)" }}>{s.counts.CRITICAL}</div><div className="l">Critical (broken today)</div></div>
        <div className="kpi"><div className="v" style={{ color: "var(--high)" }}>{s.counts.HIGH}</div><div className="l">High (quantum-vulnerable)</div></div>
      </div>

      {s.hndl_exposed && (
        <div className="hndl">
          <b>Harvest-now-decrypt-later exposure.</b> {s.hndl_asset_count} asset(s) use key exchange or encryption a quantum computer can break. With data retention of {s.mosca.retention_years} y plus {s.mosca.migration_years} y to migrate, versus {s.mosca.crqc_years} y to a quantum computer, traffic captured today can be decrypted before the data stops being sensitive.
          {s.tier0_at_risk > 0 && <> <b>{s.tier0_at_risk}</b> Tier-0 asset(s) are affected.</>}
        </div>
      )}
      {result.warnings.length > 0 && <div className="warn"><b>Scan notes</b><ul style={{ margin: "6px 0 0" }}>{result.warnings.slice(0, 8).map((w, i) => <li key={i}>{w}</li>)}</ul></div>}

      <section className="panel layers">
        <h2>Findings by layer</h2>
        {LAYERS.map(([k, label]) => {
          const total = SEVERITIES.reduce((n, x) => n + s.layers[k][x], 0);
          return (
            <div className="row" key={k}>
              <span>{label}</span>
              <div className="bar" style={{ width: `${(total / maxLayer) * 100}%`, minWidth: total ? 6 : 0 }}>
                {SEVERITIES.map((x) => s.layers[k][x] > 0 && <span key={x} title={`${x}: ${s.layers[k][x]}`} style={{ width: `${(s.layers[k][x] / total) * 100}%`, background: SEV_COLOR[x] }} />)}
              </div>
              <span className="mono">{total}</span>
            </div>
          );
        })}
        <div className="legend">{SEVERITIES.map((x) => <span key={x}><i className="dot" style={{ background: SEV_COLOR[x] }} />{x} {s.counts[x]}</span>)}</div>
      </section>

      <section className="panel">
        <h2>Cryptographic dependency graph</h2>
        <p className="hint">Each ring is a file or host; each filled node is an algorithm it uses. Drag nodes, scroll to zoom. Shows the 30 riskiest locations.</p>
        <DependencyGraph findings={result.findings} />
      </section>

      <section className="panel">
        <h2>Asset inventory</h2>
        <div className="filters">
          <div className="seg" role="group" aria-label="Severity filter">
            {["ALL", ...SEVERITIES].map((x) => <button key={x} aria-pressed={sev === x} onClick={() => setSev(x)}>{x}</button>)}
          </div>
          <div className="seg" role="group" aria-label="Layer filter">
            {[["ALL", "All layers"], ...LAYERS].map(([k, l]) => <button key={k} aria-pressed={layer === k} onClick={() => setLayer(k)}>{l}</button>)}
          </div>
          <input type="text" aria-label="Search findings" placeholder="Search path, algorithm, evidence" style={{ maxWidth: 280 }} value={q} onChange={(e) => setQ(e.target.value)} />
          <span className="hint" style={{ margin: 0 }}>{rows.length} shown</span>
        </div>
        <div className="tablewrap">
          <table>
            <thead><tr><th>Severity</th><th>Algorithm</th><th>Layer</th><th>Location</th><th>OID</th><th>PQC upgrade target</th><th>Evidence</th></tr></thead>
            <tbody>
              {rows.slice(0, 500).map((f, i) => (
                <tr key={i}>
                  <td><Sev s={f.severity} />{f.tier0 && <span className="t0">TIER-0</span>}</td>
                  <td><b>{f.algorithm}</b><div style={{ color: "var(--ink-2)", fontSize: 12 }}>{f.quantum_status}{f.hndl ? ", HNDL" : ""}</div></td>
                  <td>{f.layer}</td>
                  <td className="mono">{f.location}{f.line ? `:${f.line}` : ""}</td>
                  <td className="mono">{f.oid || "–"}</td>
                  <td>{f.pqc_target || "–"}</td>
                  <td className="mono" style={{ maxWidth: 340 }}>{f.evidence}</td>
                </tr>
              ))}
              {!rows.length && <tr><td colSpan="7" className="empty">No findings match these filters.</td></tr>}
            </tbody>
          </table>
        </div>
        {rows.length > 500 && <p className="hint" style={{ marginTop: 10 }}>Showing the first 500 of {rows.length}. Narrow the filters or download the CBOM for the full list.</p>}
      </section>

      {result.tls.length > 0 && (
        <section className="panel">
          <h2>TLS endpoints</h2>
          <div className="tablewrap"><table>
            <thead><tr><th>Endpoint</th><th>Observed by</th><th>Negotiated</th><th>Legacy versions accepted</th><th>Key exchange group</th><th>Hybrid PQC</th><th>Certificate trust</th></tr></thead>
            <tbody>{result.tls.map((t, i) => (
              <tr key={i}>
                <td className="mono">{t.location}</td>
                <td>{t.passive ? "Passive capture" : "Active probe"}</td>
                {t.reachable ? <>
                  <td>{t.negotiated.version}<div className="mono">{t.negotiated.cipher}</div></td>
                  <td>{["TLSv1.0", "TLSv1.1"].filter((v) => t.versions[v]).join(", ") || "none"}{Object.entries(t.weak_ciphers).filter(([, v]) => v).map(([k]) => ` +${k}`).join("")}</td>
                  <td>{t.group || "unknown"}</td>
                  <td>{t.pq_hybrid === true ? "Yes" : t.pq_hybrid === false ? "No" : "Unknown (needs OpenSSL 3.5+ CLI)"}</td>
                  <td>{t.trusted === true ? "Trusted" : t.trusted === false ? `Untrusted: ${t.trust_error}` : t.trust_error || "Unknown"}</td>
                </> : <td colSpan="5" style={{ color: "var(--crit)" }}>{t.error}</td>}
              </tr>))}</tbody>
          </table></div>
        </section>
      )}

      {result.certificates.length > 0 && (
        <section className="panel">
          <h2>Certificates</h2>
          <div className="tablewrap"><table>
            <thead><tr><th>Subject</th><th>Key</th><th>Signature</th><th>Expires</th><th>Where</th></tr></thead>
            <tbody>{result.certificates.map((c, i) => (
              <tr key={i}><td className="mono">{c.subject}</td><td>{c.key_algorithm}{c.key_size ? `-${c.key_size}` : ""}{c.curve ? ` (${c.curve})` : ""}</td>
                <td>{c.signature_algorithm}</td><td style={{ color: c.expired ? "var(--crit)" : undefined }}>{c.not_after.slice(0, 10)} ({c.expired ? "expired" : `${c.days_left} d`})</td><td className="mono">{c.location}</td></tr>))}</tbody>
          </table></div>
        </section>
      )}

      {result.libraries.length > 0 && (
        <section className="panel">
          <h2>Cryptographic libraries</h2>
          <div className="chips">{result.libraries.map((l, i) => <span key={i} className="chip" title={`${l.manifest} ${l.note || ""}`}>{l.name}{l.version ? ` ${l.version}` : ""}{l.pqc ? " (PQC)" : ""}{l.note && !l.pqc ? ` – ${l.note}` : ""}</span>)}</div>
        </section>
      )}
    </>
  );
}
