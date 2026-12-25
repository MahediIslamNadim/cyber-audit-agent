# Cybersecurity Multi-Agent Audit Platform

A modular, continuous-loop Defensive Cybersecurity Multi-Agent platform built with **FastAPI**, **SQLite**, and **Gemini Function Calling**, designed to run 24/7 directly on an Ubuntu VPS (no Docker) with **Start / Pause / Stop** web controls.

## Phase 1 Architecture: Modular Multi-Agent Core

```text
cyber-audit-agent/
├── agents/
│   ├── base.py                  # Shared Gemini function-calling BaseAgent & AgentResult
│   ├── code_audit_agent.py      # Specialized OWASP & secret-scanning code auditor
│   ├── server_monitor_agent.py  # Specialized Ubuntu VPS log, port & process monitor
│   ├── report_agent.py          # Correlates sub-agent outputs into unified reports
│   └── orchestrator.py          # Resilient continuous loop + Start/Pause/Stop manager
├── tools.py                     # Scoped defensive tools (Code Audit + Server Monitor)
├── database.py                  # Local SQLite persistence (findings + agent breakdown)
├── main.py                      # FastAPI web server & REST API
└── templates/index.html         # Live Multi-Agent Pipeline Web Dashboard
```

### How Each Cycle Works
1. **Concurrent Inspection:** `MultiAgentOrchestrator` dispatches `CodeAuditAgent` and `ServerMonitorAgent` concurrently.
2. **Correlation & Synthesis:** `ReportAgent` correlates findings from both agents, computes the highest accurate severity, and produces a unified defensive report.
3. **Resilient Loop:** Runs continuously until manually paused or stopped; transient API/network errors trigger automatic retry backoff without ever auto-stopping.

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
