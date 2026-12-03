"""CryptoBOM-Guard FastAPI server.  Run: uvicorn main:app --port 8000"""
import datetime as dt, ipaddress, json, os, sqlite3, uuid
from collections import defaultdict, OrderedDict
from typing import List, Optional
from fastapi import FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from scanner_engine import perform_scan, perform_passive_scan
from passive_tls import available_interface_options
from rules import mark_tier0, summarize, gate_evaluate
from cbom_builder import build_cbom, validate_cbom, findings_from_cbom
from remediator import remediate, create_github_pr, create_gitlab_mr

app = FastAPI(title="CryptoBOM-Guard", version="1.0.0")
cors_origins = os.environ.get(
    "CRYPTOBOM_CORS_ORIGINS",
    "http://localhost:5173,http://127.0.0.1:5173,https://cryptobom-guard.onrender.com",
).split(",")
cors_origins = [origin.strip() for origin in cors_origins if origin.strip()]
app.add_middleware(CORSMiddleware, allow_origins=cors_origins,
                   allow_methods=["*"], allow_headers=["*"], allow_private_network=True)


SCANS: "OrderedDict[str, dict]" = OrderedDict()
GATE_YAML = os.path.join(os.path.dirname(__file__), "..", ".github", "workflows", "cryptobom-gate.yml")
DB_PATH = os.environ.get("CRYPTOBOM_DB", os.path.join(os.path.dirname(__file__), "cryptobom.sqlite3"))
MAX_UPLOAD_BYTES = int(os.environ.get("CRYPTOBOM_MAX_UPLOAD_MB", "128")) * 1024 * 1024
MAX_UPLOADS = int(os.environ.get("CRYPTOBOM_MAX_UPLOADS", "50"))


def _init_db():
    db_dir = os.path.dirname(DB_PATH)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    with sqlite3.connect(DB_PATH) as db:
        db.execute("CREATE TABLE IF NOT EXISTS scans (scan_id TEXT PRIMARY KEY, payload TEXT NOT NULL, created_at TEXT NOT NULL)")


def _save_scan(scan):
    with sqlite3.connect(DB_PATH) as db:
        db.execute("INSERT OR REPLACE INTO scans (scan_id, payload, created_at) VALUES (?, ?, ?)",
                   (scan["scan_id"], json.dumps(scan), scan["created"]))
        db.execute("DELETE FROM scans WHERE scan_id NOT IN (SELECT scan_id FROM scans ORDER BY created_at DESC LIMIT 50)")


def _load_scan(scan_id):
    with sqlite3.connect(DB_PATH) as db:
        row = db.execute("SELECT payload FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
    return json.loads(row[0]) if row else None


_init_db()


class Opts(BaseModel):
    owner: str = ""
    target_name: str = "scan-target"
    tier0: List[str] = Field(default_factory=list)
    retention_years: int = 10
    migration_years: int = 5
    crqc_years: int = 10


def finalize(raw, o: Opts):
    findings = mark_tier0(raw["findings"], o.tier0)
    result = {"scan_id": uuid.uuid4().hex[:12], "created": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
              "target": o.target_name, "owner": o.owner, "options": o.model_dump(),
              "summary": summarize(findings, o.retention_years, o.migration_years, o.crqc_years), "findings": findings,
              "certificates": raw["certificates"], "libraries": raw["libraries"], "tls": raw["tls"],
              "warnings": raw["warnings"], "files_scanned": raw["files_scanned"]}
    result["cbom"] = build_cbom(result, o.target_name, o.owner or None)
    SCANS[result["scan_id"]] = result
    _save_scan(result)
    while len(SCANS) > 50: SCANS.popitem(last=False)
    return result


def run(**kw):
    o = kw.pop("opts")
    try:
        raw = perform_scan(**kw)
    except (ValueError, RuntimeError) as e:
        raise HTTPException(400, str(e))
    return finalize(raw, o)


def _split(s): return [x.strip() for x in s.replace("\n", ",").split(",") if x.strip()]


@app.get("/api/health")
def health(): return {"status": "ok"}


@app.post("/api/scan")
def scan_all(files: Optional[List[UploadFile]] = File(None), code: str = Form(""), filename: str = Form("snippet.py"),
             hosts: str = Form(""), repo_url: str = Form(""), repo_ref: str = Form(""), owner: str = Form(""),
             target_name: str = Form("scan-target"), tier0: str = Form(""), retention_years: int = Form(10),
             migration_years: int = Form(5), crqc_years: int = Form(10)):
    """Combined scan used by the UI: files + pasted code + live TLS hosts + git repo in one request."""
    if files and len(files) > MAX_UPLOADS:
        raise HTTPException(413, f"Maximum {MAX_UPLOADS} files per scan")
    uploads = []
    total_bytes = 0
    for f in files or []:
        if not f.filename:
            continue
        data = f.file.read(MAX_UPLOAD_BYTES + 1)
        total_bytes += len(data)
        if len(data) > MAX_UPLOAD_BYTES:
            raise HTTPException(413, f"{f.filename} exceeds the {MAX_UPLOAD_BYTES // 1048576} MB file limit")
        if total_bytes > MAX_UPLOAD_BYTES:
            raise HTTPException(413, f"Combined upload exceeds the {MAX_UPLOAD_BYTES // 1048576} MB limit")
        uploads.append((f.filename, data))
    host_list = _split(hosts)
    if not (uploads or code.strip() or host_list or repo_url.strip()):
        raise HTTPException(400, "Provide at least one of: files, code, hosts, repo_url")
    return run(files=uploads, code=code or None, filename=filename, hosts=host_list, repo_url=repo_url.strip() or None,
               repo_ref=repo_ref.strip() or None,
               opts=Opts(owner=owner, target_name=target_name, tier0=_split(tier0), retention_years=retention_years,
                         migration_years=migration_years, crqc_years=crqc_years))


@app.post("/api/scan/files")
def scan_files(files: List[UploadFile] = File(...), owner: str = Form(""), tier0: str = Form("")):
    if len(files) > MAX_UPLOADS:
        raise HTTPException(413, f"Maximum {MAX_UPLOADS} files per scan")
    uploads = []
    total_bytes = 0
    for f in files:
        data = f.file.read(MAX_UPLOAD_BYTES + 1)
        total_bytes += len(data)
        if len(data) > MAX_UPLOAD_BYTES:
            raise HTTPException(413, f"{f.filename} exceeds the {MAX_UPLOAD_BYTES // 1048576} MB file limit")
        if total_bytes > MAX_UPLOAD_BYTES:
            raise HTTPException(413, f"Combined upload exceeds the {MAX_UPLOAD_BYTES // 1048576} MB limit")
        uploads.append((f.filename, data))
    return run(files=uploads, opts=Opts(owner=owner, tier0=_split(tier0)))


class CodeReq(BaseModel):
    filename: str = "snippet.py"
    code: str
    owner: str = ""


@app.post("/api/scan/code")
def scan_code(r: CodeReq): return run(code=r.code, filename=r.filename, opts=Opts(owner=r.owner))


class TlsReq(BaseModel):
    hosts: List[str]
    owner: str = ""
    tier0: List[str] = Field(default_factory=list)


@app.post("/api/scan/tls")
def scan_tls(r: TlsReq): return run(hosts=r.hosts, opts=Opts(owner=r.owner, tier0=r.tier0))


def _require_local_capture(request: Request):
    peer = request.client.host if request.client else ""
    try:
        local = ipaddress.ip_address(peer).is_loopback
    except ValueError:
        local = False
    if not local:
        raise HTTPException(403, "passive capture controls are available only from localhost")


@app.get("/api/scan/tls/passive/interfaces")
def passive_interfaces(request: Request):
    _require_local_capture(request)
    try:
        options = available_interface_options()
        return {"interfaces": [option["name"] for option in options], "interface_options": options}
    except RuntimeError as e:
        raise HTTPException(403 if "disabled" in str(e) else 503, str(e))


class PassiveTlsReq(BaseModel):
    interface: str
    duration_seconds: int = Field(default=15, ge=1, le=60)
    owner: str = ""
    tier0: List[str] = Field(default_factory=list)


@app.post("/api/scan/tls/passive")
def scan_tls_passive(r: PassiveTlsReq, request: Request):
    _require_local_capture(request)
    try:
        raw = perform_passive_scan(r.interface, r.duration_seconds)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except RuntimeError as e:
        raise HTTPException(503, str(e))
    return finalize(raw, Opts(owner=r.owner, target_name="passive-network-capture", tier0=r.tier0))


class RepoReq(BaseModel):
    url: str
    ref: Optional[str] = None
    owner: str = ""


@app.post("/api/scan/repo")
def scan_repo(r: RepoReq): return run(repo_url=r.url, repo_ref=r.ref, opts=Opts(owner=r.owner, target_name=r.url.rstrip("/").split("/")[-1]))


@app.get("/api/scan/{scan_id}")
def get_scan(scan_id: str):
    result = SCANS.get(scan_id)
    if result is None:
        result = _load_scan(scan_id)
        if result is not None:
            SCANS[scan_id] = result
    if result is None:
        raise HTTPException(404, "unknown scan_id")
    return result


@app.get("/api/scans")
def list_scans():
    with sqlite3.connect(DB_PATH) as db:
        rows = db.execute("SELECT payload FROM scans ORDER BY created_at DESC, rowid DESC LIMIT 50").fetchall()
    return {"scans": [
        {"scan_id": scan["scan_id"], "created": scan["created"], "target": scan["target"],
         "owner": scan["owner"], "summary": scan["summary"], "files_scanned": scan["files_scanned"],
         "findings_count": len(scan["findings"])}
        for (payload,) in rows
        for scan in [json.loads(payload)]
    ]}


def _finding_identity(finding):
    return (finding.get("layer"), finding.get("location"), finding.get("line"),
            finding.get("algorithm"), finding.get("key_size"), finding.get("purpose"))


def _compare_findings(baseline, current):
    before, after = defaultdict(list), defaultdict(list)
    for finding in baseline:
        before[_finding_identity(finding)].append(finding)
    for finding in current:
        after[_finding_identity(finding)].append(finding)

    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "SAFE": 4}
    added, fixed, unchanged, severity_changed = [], [], 0, []
    for identity in before.keys() | after.keys():
        old = sorted(before[identity], key=lambda f: severity_order.get(f.get("severity"), 5))
        new = sorted(after[identity], key=lambda f: severity_order.get(f.get("severity"), 5))
        old_by_severity, new_by_severity = defaultdict(list), defaultdict(list)
        for finding in old:
            old_by_severity[finding.get("severity")].append(finding)
        for finding in new:
            new_by_severity[finding.get("severity")].append(finding)

        for severity in old_by_severity.keys() | new_by_severity.keys():
            matched = min(len(old_by_severity[severity]), len(new_by_severity[severity]))
            unchanged += matched
            del old_by_severity[severity][:matched]
            del new_by_severity[severity][:matched]

        remaining_old = sorted(
            (f for findings in old_by_severity.values() for f in findings),
            key=lambda f: severity_order.get(f.get("severity"), 5),
        )
        remaining_new = sorted(
            (f for findings in new_by_severity.values() for f in findings),
            key=lambda f: severity_order.get(f.get("severity"), 5),
        )
        changed_count = min(len(remaining_old), len(remaining_new))
        severity_changed.extend(
            {"before": remaining_old[i], "after": remaining_new[i]}
            for i in range(changed_count)
        )
        fixed.extend(remaining_old[changed_count:])
        added.extend(remaining_new[changed_count:])

    return {"added": added, "fixed": fixed, "unchanged": unchanged,
            "severity_changed": severity_changed}


@app.get("/api/scans/{baseline_scan_id}/compare/{current_scan_id}")
def compare_scans(baseline_scan_id: str, current_scan_id: str):
    baseline = SCANS.get(baseline_scan_id) or _load_scan(baseline_scan_id)
    current = SCANS.get(current_scan_id) or _load_scan(current_scan_id)
    if baseline is None or current is None:
        raise HTTPException(404, "unknown scan_id")
    changes = _compare_findings(baseline["findings"], current["findings"])
    return {"baseline": {"scan_id": baseline["scan_id"], "created": baseline["created"],
                         "target": baseline["target"], "summary": baseline["summary"]},
            "current": {"scan_id": current["scan_id"], "created": current["created"],
                        "target": current["target"], "summary": current["summary"]},
            "changes": changes,
            "counts": {"added": len(changes["added"]), "fixed": len(changes["fixed"]),
                       "unchanged": changes["unchanged"],
                       "severity_changed": len(changes["severity_changed"])}}


@app.get("/api/scan/{scan_id}/cbom")
def download_cbom(scan_id: str):
    result = SCANS.get(scan_id) or _load_scan(scan_id)
    if result is None: raise HTTPException(404, "unknown scan_id")
    return Response(json.dumps(result["cbom"], indent=2), media_type="application/vnd.cyclonedx+json",
                    headers={"Content-Disposition": "attachment; filename=cbom.json"})


class FindingsReq(BaseModel):
    scan_id: Optional[str] = None
    findings: Optional[list] = None
    cbom: Optional[dict] = None


def _findings(r: FindingsReq):
    if r.scan_id:
        result = SCANS.get(r.scan_id) or _load_scan(r.scan_id)
        if result is None: raise HTTPException(404, "unknown scan_id")
        return result["findings"]
    if r.findings is not None: return r.findings
    if r.cbom: return findings_from_cbom(r.cbom)
    raise HTTPException(400, "provide scan_id, findings or cbom")


@app.post("/api/remediate")
def api_remediate(r: FindingsReq): return remediate(_findings(r))


class PrReq(FindingsReq):
    repo: str
    token: str = ""
    base: Optional[str] = None
    provider: str = "github"


@app.post("/api/pr")
def api_pr(r: PrReq, x_github_token: Optional[str] = Header(None, alias="X-GitHub-Token"),
           x_gitlab_token: Optional[str] = Header(None, alias="X-GitLab-Token")):
    """Opens a pull/merge request. The provider token is used only for this request."""
    plan = remediate(_findings(r))
    provider = r.provider.lower()
    if provider not in ("github", "gitlab"):
        raise HTTPException(400, "provider must be github or gitlab")
    token = (x_github_token if provider == "github" else x_gitlab_token) or r.token
    if not token:
        raise HTTPException(400, f"{provider.title()} token is required")
    try:
        if provider == "github":
            return create_github_pr(r.repo, token, plan["pr"], r.base)
        return create_gitlab_mr(r.repo, token, plan["pr"], r.base)
    except (ValueError, RuntimeError) as e:
        raise HTTPException(400, str(e))


class GateReq(FindingsReq):
    fail_on: List[str] = Field(default_factory=lambda: ["CRITICAL"])


@app.post("/api/gate")
def api_gate(r: GateReq): return gate_evaluate(_findings(r), r.fail_on)


@app.get("/api/gate/workflow", response_class=PlainTextResponse)
def gate_workflow(): return open(GATE_YAML).read()


class ValReq(BaseModel):
    cbom: dict


@app.post("/api/cbom/validate")
def api_validate(r: ValReq): return validate_cbom(r.cbom)


FRONTEND_DIST = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "frontend", "dist"))
if os.path.isdir(FRONTEND_DIST):
    app.mount("/", StaticFiles(directory=FRONTEND_DIST, html=True), name="frontend")
