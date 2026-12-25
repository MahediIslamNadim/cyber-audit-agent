# Cybersecurity AI Audit Agent

A defensive, continuous-loop AI security code auditor built with **FastAPI**, **SQLite**, and the **Gemini API**, designed to run directly on an Ubuntu VPS (without Docker) behind Nginx with full **Start / Pause / Stop** web controls.

## Features
- **Continuous Resilient Loop:** Runs indefinitely until manually stopped; automatically retries on transient API/network errors without crashing.
- **Start, Pause/Resume & Stop Controls:** Managed via FastAPI endpoints and a live auto-refreshing Web Dashboard.
- **Defensive Code Auditing:** Iterates through source files in `TARGET_AUDIT_DIR` and checks for OWASP Top 10 issues and remediation steps.
- **SQLite Storage:** Persists all audit findings locally in `audit_reports.db`.

## Quick Start (Ubuntu VPS without Docker)

```bash
git clone https://github.com/MahediIslamNadim/cyber-audit-agent.git
cd cyber-audit-agent

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
nano .env  # Add your GEMINI_API_KEY and TARGET_AUDIT_DIR

mkdir -p sample_code
uvicorn main:app --host 127.0.0.1 --port 8000
```

Then configure Nginx Reverse Proxy + Basic Auth + Certbot SSL to access the dashboard securely over HTTPS.
