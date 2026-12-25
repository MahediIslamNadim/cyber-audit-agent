# Cybersecurity AI Audit Agent (15-Min Full Automation)

A full tool-calling Defensive Cybersecurity AI Agent built with **FastAPI**, **SQLite**, and **Gemini Function Calling**, designed to run 24/7 directly on an Ubuntu VPS (no Docker) and auto-run every **15 minutes** until manually stopped.

## Key Features
- **Full Tool-Calling AI Agent (`tools.py`):** Autonomously decides which defensive tools to run:
  - `list_audit_files` — Discovers source/config files inside `TARGET_AUDIT_DIR`
  - `read_code_file` — Safely inspects code (with path traversal protection)
  - `scan_file_for_secrets` — Detects hardcoded API keys, tokens, private keys, and passwords
  - `check_server_logs` — Reviews Ubuntu `auth.log`, `nginx/error.log`, and `nginx/access.log`
  - `check_open_ports` — Inspects listening ports via `ss -tuln`
  - `check_top_processes` — Inspects top CPU-consuming processes
- **15-Minute Auto-Run Scheduler:** Starts automatically on boot (`AUTO_START=true`) and runs every 15 minutes (`INTERVAL_MINUTES=15`) indefinitely. Never auto-stops on API/network errors.
- **Instant Web Controls:** **Start / Resume**, **Pause**, **Stop**, and **Run Now** with a live countdown timer and tool-usage badges.

## VPS Deployment (Ubuntu, No Docker)

```bash
git clone https://github.com/MahediIslamNadim/cyber-audit-agent.git
cd cyber-audit-agent

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
nano .env   # Add GEMINI_API_KEY and TARGET_AUDIT_DIR

# Optional: allow reading /var/log/auth.log without root
sudo usermod -aG adm cyberagent

# Test run
uvicorn main:app --host 127.0.0.1 --port 8000
```

For 24/7 background execution, copy `cyberagent.service.example` to `/etc/systemd/system/cyberagent.service`, enable it with `systemctl`, and expose it behind Nginx + Basic Auth + Certbot SSL.
