import React, { useRef, useState } from "react";
import { postForm, postJSON } from "../api.js";

const isLoopbackUi = ["localhost", "127.0.0.1", "::1"].includes(window.location.hostname);
const passiveCaptureApi = isLoopbackUi ? "" : "http://127.0.0.1:8765";

export default function ScanLauncher({ onResult }) {
  const [files, setFiles] = useState([]);
  const [over, setOver] = useState(false);
  const [code, setCode] = useState("");
  const [filename, setFilename] = useState("snippet.py");
  const [hosts, setHosts] = useState("");
  const [repo, setRepo] = useState("");
  const [owner, setOwner] = useState("");
  const [tier0, setTier0] = useState("");
  const [ret, setRet] = useState(10);
  const [mig, setMig] = useState(5);
  const [crqc, setCrqc] = useState(10);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [interfaces, setInterfaces] = useState([]);
  const [captureInterface, setCaptureInterface] = useState("");
  const [captureSeconds, setCaptureSeconds] = useState(15);
  const [captureBusy, setCaptureBusy] = useState(false);
  const input = useRef();

  const addFiles = (list) => setFiles((f) => [...f, ...Array.from(list)]);

  async function run() {
    setError(""); setBusy(true);
    try {
      const fd = new FormData();
      files.forEach((f) => fd.append("files", f, f.name));
      fd.append("code", code); fd.append("filename", filename); fd.append("hosts", hosts);
      fd.append("repo_url", repo); fd.append("owner", owner); fd.append("tier0", tier0);
      fd.append("retention_years", ret); fd.append("migration_years", mig); fd.append("crqc_years", crqc);
      fd.append("target_name", repo ? repo.split("/").pop() : files[0]?.name || hosts.split(/[,\s]+/)[0] || "scan-target");
      onResult(await postForm("/api/scan", fd));
    } catch (e) { setError(e.message); } finally { setBusy(false); }
  }

  async function loadInterfaces() {
    setError("");
    try {
      const data = await fetch(`${passiveCaptureApi}/api/scan/tls/passive/interfaces`).then(async (res) => {
        const body = await res.json();
        if (!res.ok) throw new Error(body.detail || `${res.status} ${res.statusText}`);
        return body;
      });
      const options = data.interface_options || data.interfaces.map((name) => ({ name, label: name, is_default: false }));
      setInterfaces(options);
      const defaultInterface = options.find((iface) => iface.is_default) || options[0];
      if (!captureInterface && defaultInterface) setCaptureInterface(defaultInterface.name);
    } catch (e) {
      setError(passiveCaptureApi && e instanceof TypeError
        ? "Cannot connect to the local capture helper at 127.0.0.1:8765. Start the backend on your computer and allow this website to access the local network."
        : e.message);
    }
  }

  async function runPassiveCapture() {
    setError(""); setCaptureBusy(true);
    try {
      onResult(await postJSON(`${passiveCaptureApi}/api/scan/tls/passive`, {
        interface: captureInterface,
        duration_seconds: Number(captureSeconds),
        owner,
        tier0: tier0.split(",").map((x) => x.trim()).filter(Boolean),
      }));
    } catch (e) {
      setError(passiveCaptureApi && e instanceof TypeError
        ? "Cannot connect to the local capture helper at 127.0.0.1:8765. Start the backend on your computer and allow this website to access the local network."
        : e.message);
    } finally { setCaptureBusy(false); }
  }

  return (
    <>
      <div className="grid2">
        <section className="panel">
          <h2>Files and binaries</h2>
          <p className="hint">Source (.py .java .go .c .cpp .rs), configs, certificates, compiled binaries (.exe .so .bin .class), .zip/.jar, and Docker image tars from <span className="mono">docker save</span>.</p>
          <div className={"drop" + (over ? " over" : "")} role="button" tabIndex={0}
            onClick={() => input.current.click()} onKeyDown={(e) => e.key === "Enter" && input.current.click()}
            onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
            onDrop={(e) => { e.preventDefault(); setOver(false); addFiles(e.dataTransfer.files); }}>
            Drop files here or click to choose
            <input ref={input} type="file" multiple hidden onChange={(e) => { addFiles(e.target.files); e.target.value = ""; }} />
          </div>
          <div className="chips">
            {files.map((f, i) => (
              <span className="chip" key={i}>{f.name} <button aria-label={`remove ${f.name}`} style={{ border: 0, background: "none", cursor: "pointer" }}
                onClick={() => setFiles(files.filter((_, j) => j !== i))}>×</button></span>
            ))}
          </div>
          <label className="f" htmlFor="repo">Public git repository (https URL)</label>
          <input id="repo" type="text" placeholder="https://github.com/org/service" value={repo} onChange={(e) => setRepo(e.target.value)} />
        </section>

        <section className="panel">
          <h2>Live TLS endpoints</h2>
          <p className="hint">One host per line or comma-separated. Optional port: <span className="mono">host:8443</span>. The server performs real TLS handshakes and probes legacy versions and weak ciphers.</p>
          <textarea style={{ minHeight: 90 }} aria-label="TLS hosts" placeholder={"payments.yourcompany.com\napi.yourcompany.com:8443"} value={hosts} onChange={(e) => setHosts(e.target.value)} />
          <h3 style={{ marginTop: 16 }}>Passive TLS fingerprinting</h3>
          <p className="hint">Observes TLS handshakes visible on your computer's interface for up to 60 seconds. When using the live website, run the local capture helper on your computer. Capture must be enabled with <span className="mono">CRYPTOBOM_ENABLE_PASSIVE_CAPTURE=1</span>; Windows may require Npcap and administrator permission. TLS 1.3 hides certificate details from passive observers.</p>
          <div className="filters">
            <label className="f" htmlFor="capture-interface">Network interface</label>
            <select id="capture-interface" value={captureInterface} onChange={(e) => setCaptureInterface(e.target.value)}>
              <option value="">Select an interface</option>
              {interfaces.map((iface) => <option key={iface.name} value={iface.name}>{iface.label}</option>)}
            </select>
            <button className="btn ghost" type="button" onClick={loadInterfaces}>Load interfaces</button>
            <label className="f" htmlFor="capture-seconds">Seconds</label>
            <input id="capture-seconds" type="number" min="1" max="60" value={captureSeconds}
              onChange={(e) => setCaptureSeconds(Math.min(60, Math.max(1, Number(e.target.value))))} style={{ maxWidth: 90 }} />
            <button className="btn" type="button" disabled={captureBusy || !captureInterface}
              onClick={runPassiveCapture}>{captureBusy ? "Capturing…" : "Capture visible TLS traffic"}</button>
          </div>
          <h2 style={{ marginTop: 18 }}>Paste code</h2>
          <label className="f" htmlFor="fn">File name (sets the language)</label>
          <input id="fn" type="text" value={filename} onChange={(e) => setFilename(e.target.value)} />
          <textarea aria-label="Code" style={{ marginTop: 8 }} placeholder="Paste a snippet to scan it immediately" value={code} onChange={(e) => setCode(e.target.value)} />
        </section>
      </div>

      <section className="panel">
        <h2>Risk context</h2>
        <p className="hint">Used for the owner field in the CBOM, Tier-0 mapping, and the harvest-now-decrypt-later (Mosca) calculation.</p>
        <div className="grid2">
          <div>
            <label className="f" htmlFor="own">Owner (team or service)</label>
            <input id="own" type="text" value={owner} onChange={(e) => setOwner(e.target.value)} />
            <label className="f" htmlFor="t0">Tier-0 asset patterns (comma-separated, matched against file path or host)</label>
            <input id="t0" type="text" placeholder="payment, auth, vault" value={tier0} onChange={(e) => setTier0(e.target.value)} />
          </div>
          <div>
            <label className="f" htmlFor="r1">Years the data must stay confidential</label>
            <input id="r1" type="number" min="0" value={ret} onChange={(e) => setRet(+e.target.value)} />
            <label className="f" htmlFor="r2">Years your PQC migration will take</label>
            <input id="r2" type="number" min="0" value={mig} onChange={(e) => setMig(+e.target.value)} />
            <label className="f" htmlFor="r3">Years until a cryptographically relevant quantum computer</label>
            <input id="r3" type="number" min="1" value={crqc} onChange={(e) => setCrqc(+e.target.value)} />
          </div>
        </div>
      </section>

      {error && <div className="error" role="alert">{error}</div>}
      <button className="btn" disabled={busy || !(files.length || code.trim() || hosts.trim() || repo.trim())} onClick={run}>
        {busy ? "Scanning…" : "Run CryptoBOM Scan"}
      </button>
    </>
  );
}
