import React, { useEffect, useState } from "react";
import { getText } from "../api.js";

function scanLabel(scan) {
  const date = new Date(scan.created).toLocaleString();
  return `${scan.target} — ${date} (${scan.findings_count} findings)`;
}

function FindingTable({ title, findings, changed = false }) {
  if (!findings.length) return null;
  return (
    <section className="panel">
      <h3>{title}</h3>
      <div className="tablewrap">
        <table>
          <thead><tr><th>Algorithm</th><th>Location</th><th>Severity</th>{changed && <th>Current severity</th>}</tr></thead>
          <tbody>{findings.map((item, index) => {
            const before = changed ? item.before : item;
            const after = changed ? item.after : null;
            return (
              <tr key={`${before.location}-${before.line}-${before.algorithm}-${index}`}>
                <td>{before.algorithm}</td>
                <td className="mono">{before.location}{before.line ? `:${before.line}` : ""}</td>
                <td>{before.severity}</td>
                {changed && <td>{after.severity}</td>}
              </tr>
            );
          })}</tbody>
        </table>
      </div>
    </section>
  );
}

export default function History({ onOpen }) {
  const [scans, setScans] = useState([]);
  const [baselineId, setBaselineId] = useState("");
  const [currentId, setCurrentId] = useState("");
  const [comparison, setComparison] = useState(null);
  const [busy, setBusy] = useState(false);
  const [openingId, setOpeningId] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    getText("/api/scans")
      .then((data) => {
        if (!active) return;
        setScans(data.scans);
        if (data.scans.length) {
          setCurrentId(data.scans[0].scan_id);
          setBaselineId(data.scans.length > 1 ? data.scans[1].scan_id : data.scans[0].scan_id);
        }
      })
      .catch((e) => { if (active) setError(e.message); });
    return () => { active = false; };
  }, []);

  async function compare() {
    setError("");
    setBusy(true);
    try {
      const data = await getText(`/api/scans/${encodeURIComponent(baselineId)}/compare/${encodeURIComponent(currentId)}`);
      setComparison(data);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  async function open(scanId) {
    setError("");
    setOpeningId(scanId);
    try {
      await onOpen(scanId);
    } catch (e) {
      setError(e.message);
    } finally {
      setOpeningId("");
    }
  }

  return (
    <>
      <section className="panel">
        <h2>Scan history</h2>
        <p className="hint">Saved scans are kept in the local database (up to 50). Reopen a scan or compare its findings with another run.</p>
        {error && <div className="error" role="alert">{error}</div>}
        {!scans.length && !error ? <div className="empty">No saved scans yet. Run a scan to start building history.</div> : null}
        {scans.length > 0 && (
          <>
            <div className="grid2 history-selectors">
              <div>
                <label className="f" htmlFor="history-baseline">Baseline scan</label>
                <select id="history-baseline" value={baselineId} onChange={(e) => setBaselineId(e.target.value)}>
                  {scans.map((scan) => <option key={scan.scan_id} value={scan.scan_id}>{scanLabel(scan)}</option>)}
                </select>
              </div>
              <div>
                <label className="f" htmlFor="history-current">Current scan</label>
                <select id="history-current" value={currentId} onChange={(e) => setCurrentId(e.target.value)}>
                  {scans.map((scan) => <option key={scan.scan_id} value={scan.scan_id}>{scanLabel(scan)}</option>)}
                </select>
              </div>
            </div>
            <button className="btn" disabled={busy || !baselineId || !currentId} onClick={compare}>
              {busy ? "Comparing…" : "Compare scans"}
            </button>
            <div className="tablewrap history-table">
              <table>
                <thead><tr><th>Target</th><th>Scanned</th><th>Readiness</th><th>Findings</th><th>Files</th><th></th></tr></thead>
                <tbody>{scans.map((scan) => (
                  <tr key={scan.scan_id}>
                    <td>{scan.target}</td>
                    <td>{new Date(scan.created).toLocaleString()}</td>
                    <td>{scan.summary.quantum_readiness_score ?? "–"}</td>
                    <td>{scan.findings_count}</td>
                    <td>{scan.files_scanned}</td>
                    <td><button className="btn small ghost" disabled={openingId === scan.scan_id}
                      onClick={() => open(scan.scan_id)}>{openingId === scan.scan_id ? "Opening…" : "Open"}</button></td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          </>
        )}
      </section>

      {comparison && (
        <>
          <section className="panel">
            <h2>Comparison results</h2>
            <p className="hint">{comparison.baseline.target} baseline → {comparison.current.target} current</p>
            <div className="history-counts">
              <div><b>{comparison.counts.added}</b><span>New</span></div>
              <div><b>{comparison.counts.fixed}</b><span>Fixed</span></div>
              <div><b>{comparison.counts.severity_changed}</b><span>Severity changed</span></div>
              <div><b>{comparison.counts.unchanged}</b><span>Unchanged</span></div>
            </div>
          </section>
          <FindingTable title="New findings" findings={comparison.changes.added} />
          <FindingTable title="Fixed findings" findings={comparison.changes.fixed} />
          <FindingTable title="Findings with changed severity" findings={comparison.changes.severity_changed} changed />
        </>
      )}
    </>
  );
}
