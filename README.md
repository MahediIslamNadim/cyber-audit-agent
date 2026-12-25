# Cybersecurity Multi-Agent Audit Platform

A modular, continuous-loop Defensive Cybersecurity Multi-Agent platform built with **FastAPI**, **SQLite**, and **Gemini Function Calling**, designed to run 24/7 directly on an Ubuntu VPS (no Docker) with **Start / Pause / Stop** web controls.

---

## Visual System Architecture

```mermaid
flowchart TD
    User["User Browser"] -->|HTTPS| Nginx["Nginx Reverse Proxy + SSL + Basic Auth"]
    Nginx -->|HTTP 127.0.0.1:8000| FastAPI["FastAPI Web Server (main.py)"]

    FastAPI -->|"Start / Pause / Stop"| Orch["MultiAgentOrchestrator (agents/orchestrator.py)"]
    FastAPI -->|"GET /api/status"| DB[("SQLite DB (audit_reports.db)")]

    Orch -->|"Concurrent Dispatch"| CodeAgent["CodeAuditAgent"]
    Orch -->|"Concurrent Dispatch"| ServerAgent["ServerMonitorAgent"]

    CodeAgent -->|"Function Calling"| CodeTools["Code Tools: list_audit_files, read_code_file, scan_file_for_secrets"]
    ServerAgent -->|"Function Calling"| ServerTools["Server Tools: check_server_logs, check_open_ports, check_top_processes"]

    CodeTools --> CodeOut["Code Audit Findings"]
    ServerTools --> ServerOut["Server Telemetry Findings"]

    CodeOut --> ReportAgent["ReportAgent (Correlation & Severity Scoring)"]
    ServerOut --> ReportAgent

    ReportAgent -->|"Save Unified Report"| DB
    DB -->|"Auto-Refresh Every 2s"| FastAPI
```

---

## Continuous Loop & Control State Machine

The orchestrator runs indefinitely until manually stopped. Transient API or network errors trigger an automatic retry backoff instead of crashing.

```mermaid
stateDiagram-v2
    [*] --> Stopped
    Stopped --> Running: POST /api/start (or AUTO_START=true)
    Running --> Paused: POST /api/pause
    Paused --> Running: POST /api/start (Resume)
    Running --> Running: Cycle Complete -> Sleep -> Next Cycle
    Running --> Running: API/Network Error -> Retry Backoff (No Auto-Stop)
    Running --> Stopping: POST /api/stop
    Paused --> Stopping: POST /api/stop
    Stopping --> Stopped: Loop Exited Safely
```

---

## Audit Cycle Sequence Flow

```mermaid
sequenceDiagram
    autonumber
    participant O as MultiAgentOrchestrator
    participant C as CodeAuditAgent
    participant S as ServerMonitorAgent
    participant G as Gemini API
    participant T as Scoped Tools (tools.py)
    participant R as ReportAgent
    participant DB as SQLite (audit_reports.db)

    O->>C: Dispatch Code Audit Cycle #N
    O->>S: Dispatch Server Monitor Cycle #N

    par Parallel Sub-Agent Execution
        C->>G: Prompt + CODE_AUDIT_TOOLS
        G-->>C: Tool Call (list / read / scan_secrets)
        C->>T: Execute Read-Only Code Tool
        T-->>C: File Content / Secret Matches
        C->>G: Return Tool Result
        G-->>C: Code Audit Report + Severity
    and
        S->>G: Prompt + SERVER_MONITOR_TOOLS
        G-->>S: Tool Call (ports / processes / logs)
        S->>T: Execute Read-Only Server Tool
        T-->>S: Telemetry & Log Tail
        S->>G: Return Tool Result
        G-->>S: Server Monitor Report + Severity
    end

    C-->>O: AgentResult (Code)
    S-->>O: AgentResult (Server)

    O->>R: Synthesize & Correlate Results
    R->>G: Correlate Findings & Compute Max Severity
    G-->>R: Unified Security Report
    R-->>O: Final AgentResult

    O->>DB: save_finding(iteration, severity, tools_used, report)
```

---

## Phase 1 Project Structure

```text
cyber-audit-agent/
├── agents/
│   ├── __init__.py
│   ├── base.py                  # Shared Gemini function-calling BaseAgent & AgentResult
│   ├── code_audit_agent.py      # Specialized OWASP & secret-scanning code auditor
│   ├── server_monitor_agent.py  # Specialized Ubuntu VPS log, port & process monitor
│   ├── report_agent.py          # Correlates sub-agent outputs into unified reports
│   └── orchestrator.py          # Resilient continuous loop + Start/Pause/Stop manager
├── templates/
│   └── index.html               # Live Multi-Agent Pipeline Web Dashboard
├── tools.py                     # Scoped defensive tools (Code Audit + Server Monitor)
├── database.py                  # Local SQLite persistence (findings + agent breakdown)
├── main.py                      # FastAPI web server & REST API
├── cyberagent.service.example   # Ubuntu systemd 24/7 background service template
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

For 24/7 background execution, copy `cyberagent.service.example` to `/etc/systemd/system/cyberagent.service`, enable it via `systemctl`, and expose it behind **Nginx + Basic Auth + Certbot SSL**.
