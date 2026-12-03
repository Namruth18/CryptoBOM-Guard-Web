# CryptoBOM-Guard

live:https://cryptobom-guard.onrender.com/



Cryptographic inventory, CycloneDX 1.6 CBOM and post-quantum readiness. Everything runs on real inputs: uploaded files, git repos and live TLS handshakes.

## Run it (VS Code terminal)

Backend (Terminal 1):
    cd backend
    python -m venv .venv
    .venv\Scripts\activate          # Windows   (macOS/Linux: source .venv/bin/activate)
    pip install -r requirements.txt
    python -m pytest tests -q
    uvicorn main:app --port 8000 --reload

Frontend (Terminal 2):
    cd frontend
    npm install
    npm run dev                     # open http://localhost:5173

API docs: http://localhost:8000/docs

## Deploy on Render

1. In Render, choose **New → Blueprint**, connect this GitHub repository, and select the `render.yaml` file.
2. Deploy the `cryptobom-guard` service. Render builds the frontend and backend into one service, so the website and `/api` endpoints use the same URL.
3. Keep automatic deploys enabled. Each push to `main` triggers a new deployment.

The VS Code workspace is configured to sync after a successful Git commit. Save your changes, review and commit them in Source Control, then VS Code pushes them to GitHub and Render deploys the new commit. Saving files alone does not publish them.

The free Render service uses temporary disk storage. Scan history in SQLite may be lost when the service restarts or redeploys; use persistent storage if you need history retained.

## Scan history
Open the **History & Compare** tab to reopen saved scans or compare findings between two runs. The backend keeps the latest 50 scans in its SQLite database (`backend/cryptobom.sqlite3` by default; override with `CRYPTOBOM_DB`).

## Optional but recommended
* OpenSSL 3.5+ on PATH: lets the TLS scanner say definitively whether a server negotiates X25519MLKEM768.
* git on PATH: needed for repo scanning and the CI gate.
* Private/loopback network targets are blocked by default. Set `CRYPTOBOM_ALLOW_PRIVATE=1` only for trusted local/development use.
* `CRYPTOBOM_DB` overrides the SQLite scan database location.
* `CRYPTOBOM_MAX_UPLOAD_MB` and `CRYPTOBOM_MAX_UPLOADS` control upload limits (128 MB and 50 uploads by default).
* Passive TLS capture is opt-in: set `CRYPTOBOM_ENABLE_PASSIVE_CAPTURE=1` before starting the backend. On Windows, install Npcap and run with the required capture permissions. The feature captures metadata only, for at most 60 seconds, on the selected interface and ports 443/8443. TLS 1.3 encrypts certificate messages, so passive capture cannot report their certificate chain; use the active TLS probe for certificate details.
* To use passive capture from the live website, run the backend on the same computer as your browser; the live site sends only passive-capture requests to this loopback service, so traffic is captured from your computer rather than Render. From the `backend` directory, start it with:

  ```powershell
  $env:CRYPTOBOM_ENABLE_PASSIVE_CAPTURE = "1"
  uvicorn main:app --host 127.0.0.1 --port 8765
  ```

  Keep the backend bound to `127.0.0.1`. The default CORS allowlist includes `https://cryptobom-guard.onrender.com`; for a custom live domain, set `CRYPTOBOM_CORS_ORIGINS` to that exact origin before starting the backend. The browser may ask permission for the website to access the local network. The helper is still subject to the same Npcap and capture-permission requirements.
* Rust source files are parsed with Tree-sitter. GitHub pull requests and GitLab.com merge requests can be created from the remediation page with a provider token.

## CI gate
`python backend/gate.py --base origin/main --fail-on CRITICAL` (used by .github/workflows/cryptobom-gate.yml).


Run Backend: cd C:\Users\Admin\Projects\CryptoBOM-Guard-Web\CryptoBOM-Guard-Web\backend
.venv\Scripts\activate
uvicorn main:app --host 127.0.0.1 --port 8765

Run Frontend 
cd C:\Users\Admin\Projects\CryptoBOM-Guard-Web\CryptoBOM-Guard-Web\frontend
npm run dev
