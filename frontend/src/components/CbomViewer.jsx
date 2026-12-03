import React, { useState } from "react";
import { postJSON } from "../api.js";

function Node({ k, v, depth = 0 }) {
  const [open, setOpen] = useState(depth < 1);
  const isObj = v !== null && typeof v === "object";
  const label = k !== undefined && <span className="k">{JSON.stringify(k)}: </span>;
  if (!isObj) return <div>{label}<span className={typeof v === "string" ? "s" : "n"}>{JSON.stringify(v)}</span></div>;
  const entries = Array.isArray(v) ? v.map((x, i) => [i, x]) : Object.entries(v);
  return (
    <details open={open} onToggle={(e) => setOpen(e.target.open)}>
      <summary>{label}{Array.isArray(v) ? `[${entries.length}]` : `{${entries.length}}`}</summary>
      {open && <div className="kids">{entries.slice(0, 300).map(([kk, vv]) => <Node key={kk} k={Array.isArray(v) ? undefined : kk} v={vv} depth={depth + 1} />)}
        {entries.length > 300 && <div>… {entries.length - 300} more (download the file for everything)</div>}</div>}
    </details>
  );
}

export default function CbomViewer({ result }) {
  const [raw, setRaw] = useState(false);
  const [val, setVal] = useState(null);
  const [busy, setBusy] = useState(false);
  if (!result) return <div className="panel empty">Run a scan first to generate the CBOM.</div>;
  const text = JSON.stringify(result.cbom, null, 2);

  const download = () => {
    const url = URL.createObjectURL(new Blob([text], { type: "application/vnd.cyclonedx+json" }));
    const a = document.createElement("a"); a.href = url; a.download = "cbom.json"; a.click(); URL.revokeObjectURL(url);
  };
  const validate = async () => {
    setBusy(true);
    try { setVal(await postJSON("/api/cbom/validate", { cbom: result.cbom })); }
    catch (e) { setVal({ valid: false, errors: [e.message] }); } finally { setBusy(false); }
  };

  return (
    <section className="panel">
      <h2>CycloneDX 1.6 Cryptographic Bill of Materials</h2>
      <p className="hint">{result.cbom.components.length} components. Serial {result.cbom.serialNumber}.</p>
      <div className="filters">
        <button className="btn" onClick={download}>Download cbom.json</button>
        <button className="btn ghost" disabled={busy} onClick={validate}>{busy ? "Validating…" : "Validate against CycloneDX 1.6 schema"}</button>
        <button className="btn ghost" onClick={() => setRaw(!raw)}>{raw ? "Tree view" : "Raw JSON"}</button>
        {val && <span className={"status " + (val.valid ? "PASSED" : "FAILED")}>{val.valid ? "SCHEMA VALID" : "INVALID"}</span>}
      </div>
      {val && !val.valid && <div className="error">{val.errors.join("\n")}</div>}
      {raw ? <pre className="code">{text.length > 400000 ? text.slice(0, 400000) + "\n… truncated, download for full file" : text}</pre>
        : <div className="tree"><Node v={result.cbom} /></div>}
    </section>
  );
}
