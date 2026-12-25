# Cybersecurity AI Audit Agent

A continuous-loop Defensive Cybersecurity AI Agent built with **FastAPI**, **SQLite**, and **Gemini Function Calling**, designed to run 24/7 on an Ubuntu VPS (no Docker) with **Start / Pause / Stop** web controls.

## Features
- **Continuous Resilient Loop (`agent_engine.py`):** Runs continuously until manually paused or stopped; automatically retries on transient API/network errors.
- **Defensive Tool-Calling (`tools.py`):** Inspects authorized local source files, scans for hardcoded secrets, checks server logs, listening ports, and top processes.
- **Local Storage Only (`database.py`):** All findings are saved locally in `audit_reports.db` and displayed on the Web Dashboard.

## VPS Setup (Ubuntu, No Docker)

```bash
git clone https://github.com/MahediIslamNadim/cyber-audit-agent.git
cd cyber-audit-agent

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
nano .env   # Add GEMINI_API_KEY and TARGET_AUDIT_DIR

uvicorn main:app --host 127.0.0.1 --port 8000
```
