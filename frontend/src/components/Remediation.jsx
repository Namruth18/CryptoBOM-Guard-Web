import React, { useEffect, useState } from "react";
import { postJSON, getText } from "../api.js";

export default function Remediation({ result }) {
  const [plan, setPlan] = useState(null);
  const [cfg, setCfg] = useState("nginx");
  const [copied, setCopied] = useState(false);
  const [failOn, setFailOn] = useState(["CRITICAL"]);
  const [gate, setGate] = useState(null);
  const [yaml, setYaml] = useState("");
  const [provider, setProvider] = useState("github");
  const [repo, setRepo] = useState("");
  const [token, setToken] = useState("");
  const [base, setBase] = useState("");
  const [pr, setPr] = useState(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const id = result?.scan_id;

  useEffect(() => {
    if (!id) return;
    setErr(""); setPr(null);
    postJSON("/api/remediate", { scan_id: id }).then(setPlan).catch((e) => setErr(e.message));
    getText("/api/gate/workflow").then(setYaml).catch(() => {});
  }, [id]);
  useEffect(() => {
    if (id) postJSON("/api/gate", { scan_id: id, fail_on: failOn }).then(setGate).catch((e) => setErr(e.message));
  }, [id, failOn]);

  if (!result) return <div className="panel empty">Run a scan first to generate remediation.</div>;

  const copy = async () => { await navigator.clipboard.writeText(plan.configs[cfg]); setCopied(true); setTimeout(() => setCopied(false), 1500); };
  const openPr = async () => {
    setBusy(true); setErr(""); setPr(null);
    try {
      const tokenHeader = provider === "github" ? "X-GitHub-Token" : "X-GitLab-Token";
      setPr(await postJSON("/api/pr", {
        scan_id: id, repo: repo.trim(), base: base.trim() || null, provider,
      }, { [tokenHeader]: token }));
      setToken("");
    }
    catch (e) { setErr(e.message); } finally { setBusy(false); }
  };

  return (
    <>
      {err && <div className="error" role="alert">{err}</div>}
      <section className="panel">
        <h2>Hybrid post-quantum TLS configuration</h2>
        <p className="hint">Enables X25519MLKEM768 (X25519 + ML-KEM-768) while keeping classical groups for older clients. Needs OpenSSL 3.5+ (or Go 1.24+) on the terminating server.
          {plan?.tls_hosts.length > 0 && <> Endpoints in this scan that need it: <b>{plan.tls_hosts.join(", ")}</b>.</>}</p>
        {plan && <>
          <div className="tabsmall">{Object.keys(plan.configs).map((k) => <button key={k} aria-pressed={cfg === k} onClick={() => setCfg(k)}>{k}</button>)}
            <button className="btn small" style={{ marginLeft: "auto" }} onClick={copy}>{copied ? "Copied" : "Copy config"}</button></div>
          <pre className="code">{plan.configs[cfg]}</pre>
        </>}
      </section>

      <section className="panel">
        <h2>CI/CD policy gate</h2>
        <p className="hint">The workflow below runs <span className="mono">backend/gate.py</span> on every pull request and fails the build only for cryptography the PR adds.</p>
        <div className="filters">
          <label htmlFor="fo" style={{ fontWeight: 600 }}>Fail on</label>
          <select id="fo" style={{ width: "auto" }} value={failOn.join(",")} onChange={(e) => setFailOn(e.target.value.split(","))}>
            <option value="CRITICAL">CRITICAL</option><option value="CRITICAL,HIGH">CRITICAL + HIGH</option><option value="CRITICAL,HIGH,MEDIUM">CRITICAL + HIGH + MEDIUM</option>
          </select>
          {gate && <span className={"status " + gate.status}>{gate.status} (exit {gate.exit_code})</span>}
          {gate && <span className="hint" style={{ margin: 0 }}>{gate.violations.length} violation(s) in the current scan</span>}
        </div>
        {gate?.violations.length > 0 && <div className="tablewrap" style={{ maxHeight: 220, overflow: "auto", marginBottom: 12 }}><table><tbody>
          {gate.violations.slice(0, 50).map((v, i) => <tr key={i}><td className="mono">{v.location}{v.line ? `:${v.line}` : ""}</td><td>{v.algorithm}</td><td>{v.fix}</td></tr>)}</tbody></table></div>}
        <pre className="code">{yaml || "Loading workflow…"}</pre>
      </section>

      <section className="panel">
        <h2>Code and configuration fixes ({plan?.code_fixes.length ?? 0})</h2>
        <div className="tablewrap" style={{ maxHeight: 360, overflow: "auto" }}><table>
          <thead><tr><th>Severity</th><th>Location</th><th>Algorithm</th><th>Fix</th></tr></thead>
          <tbody>{plan?.code_fixes.slice(0, 300).map((x, i) => <tr key={i}><td>{x.severity}</td><td className="mono">{x.location}{x.line ? `:${x.line}` : ""}</td><td>{x.algorithm}</td><td>{x.fix}</td></tr>)}</tbody>
        </table></div>
      </section>

      <section className="panel">
        <h2>Open a GitHub pull request or GitLab merge request</h2>
        <p className="hint">Creates a branch, commits the configs and a remediation report, and opens a request. The provider token is sent only for this request and is not stored.</p>
        <div className="grid2">
          <div>
            <label className="f" htmlFor="provider">Provider</label>
            <select id="provider" value={provider} onChange={(e) => setProvider(e.target.value)}>
              <option value="github">GitHub</option><option value="gitlab">GitLab.com</option>
            </select>
            <label className="f" htmlFor="gr">{provider === "github" ? "Repository (owner/name)" : "Project path (group/subgroup/project)"}</label>
            <input id="gr" type="text" placeholder={provider === "github" ? "your-org/payments-service" : "your-group/payments-service"}
              value={repo} onChange={(e) => setRepo(e.target.value)} />
          </div>
          <div><label className="f" htmlFor="gb">Base branch (optional)</label><input id="gb" type="text" placeholder="default branch" value={base} onChange={(e) => setBase(e.target.value)} /></div>
        </div>
        <label className="f" htmlFor="gt">{provider === "github" ? "GitHub token" : "GitLab token"}</label>
        <input id="gt" type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} />
        <div style={{ marginTop: 14 }}><button className="btn" disabled={busy || !repo || !token || !plan} onClick={openPr}>
          {busy ? "Opening request…" : provider === "github" ? "Open pull request" : "Open merge request"}
        </button></div>
        {pr && <p>Request created: <a href={pr.url} target="_blank" rel="noreferrer">{pr.url}</a></p>}
      </section>
    </>
  );
}
