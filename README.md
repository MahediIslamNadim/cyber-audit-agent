# Cybersecurity Multi-Agent Audit Platform

A modular, continuous-loop Defensive Cybersecurity Multi-Agent platform with **Real-Time WebSocket Streaming (Phase 2)** and **Adaptive Bug Pattern Learning**, built with **FastAPI**, **SQLite**, and **Gemini Function Calling**, designed to run 24/7 directly on an Ubuntu VPS (no Docker) with **Start / Pause / Stop** web controls.

---

## Visual System Architecture

```mermaid
flowchart TD
    User["User Browser"] -->|"HTTPS + WSS"| Nginx["Nginx Reverse Proxy + SSL + Basic Auth"]
    Nginx -->|"HTTP + WS 127.0.0.1:8000"| FastAPI["FastAPI Web Server (main.py)"]

    FastAPI -->|"Start / Pause / Stop"| Orch["MultiAgentOrchestrator (agents/orchestrator.py)"]
    FastAPI <-->|"WebSocket /ws/live"| EventBus["LiveEventBus (event_bus.py)"]
    FastAPI -->|"GET /api/status & /api/patterns"| DB[("SQLite DB: findings + learned_patterns")]

    Orch -->|"Live Telemetry & State"| EventBus
    Orch -->|"Concurrent Dispatch"| CodeAgent["CodeAuditAgent"]
    Orch -->|"Concurrent Dispatch"| ServerAgent["ServerMonitorAgent"]

    DB -.->|"Feeds Learned Patterns & Regex Signatures"| CodeAgent

    CodeAgent -->|"Function Calling + Live Tool Events"| CodeTools["Code Tools: list_audit_files, read_code_file, scan_file_for_secrets, scan_with_learned_patterns"]
    ServerAgent -->|"Function Calling + Live Tool Events"| ServerTools["Server Tools: check_server_logs, check_open_ports, check_top_processes"]

    CodeTools -->|"Stream Tool Calls"| EventBus
    ServerTools -->|"Stream Tool Calls"| EventBus

    CodeTools --> CodeOut["Code Audit Findings"]
    ServerTools --> ServerOut["Server Telemetry Findings"]

    CodeOut --> ReportAgent["ReportAgent (Correlation & Severity Scoring)"]
    ServerOut --> ReportAgent

    ReportAgent -->|"Save Unified Report"| DB
    ReportAgent -->|"Pass Findings"| Learner["PatternLearnerAgent (Extracts & Reinforces Patterns)"]
    Learner -->|"Upsert Bug Patterns + Regex"| DB
```

---

## Continuous Loop & Control State Machine

```mermaid
stateDiagram-v2
    [*] --> Stopped
    Stopped --> Running: POST /api/start (or AUTO_START=true)
    Running --> Paused: POST /api/pause
    Paused --> Running: POST /api/start (Resume)
    Running --> Running: Cycle Complete -> Learn Patterns -> Stream WS -> Next Cycle
    Running --> Running: API/Network Error -> Retry Backoff (No Auto-Stop)
    Running --> Stopping: POST /api/stop
    Paused --> Stopping: POST /api/stop
    Stopping --> Stopped: Loop Exited Safely
```

---

## Project Structure

```text
cyber-audit-agent/
├── agents/
│   ├── __init__.py
│   ├── base.py                   # Shared Gemini function-calling BaseAgent + live WS tool events
│   ├── code_audit_agent.py       # Code auditor using OWASP checks + Learned Pattern Memory
│   ├── server_monitor_agent.py   # Ubuntu VPS log, port & process monitor
│   ├── report_agent.py           # Correlates sub-agent outputs into unified reports
│   ├── pattern_learner_agent.py  # Extracts & reinforces reusable bug patterns + regex rules
│   └── orchestrator.py           # Resilient continuous loop + Start/Pause/Stop + EventBus
├── templates/
│   └── index.html                # Live WebSocket Terminal + Multi-Agent Pipeline Dashboard
├── event_bus.py                  # Thread-safe WebSocket ConnectionManager & event ring buffer
├── tools.py                      # Scoped defensive tools (+ scan_with_learned_patterns)
├── database.py                   # SQLite persistence (findings + learned_patterns)
├── main.py                       # FastAPI web server, REST API & /ws/live WebSocket
├── cyberagent.service.example    # Ubuntu systemd 24/7 background service template
├── requirements.txt
└── .env.example
```

---

## VPS Setup (Ubuntu, No Docker)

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

uvicorn main:app --host 127.0.0.1 --port 8000
```

> **Nginx WebSocket Note:** Ensure your Nginx `location /` block includes `proxy_http_version 1.1;`, `proxy_set_header Upgrade $http_upgrade;`, and `proxy_set_header Connection "upgrade";` so `/ws/live` streams cleanly over HTTPS (`wss://`).
