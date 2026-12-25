# Cybersecurity Multi-Agent Audit Platform

A modular, continuous-loop Defensive Cybersecurity Multi-Agent platform with **JWT/Session Security (Phase 3)**, **Real-Time WebSocket Streaming (Phase 2)**, **Adaptive Bug Pattern Learning**, and **Autonomous Tool Auto-Installation**, built with **FastAPI**, **SQLite**, and **Gemini Function Calling**, designed to run 24/7 directly on an Ubuntu VPS (no Docker).

---

## Visual System Architecture

```mermaid
flowchart TD
    User["User Browser"] -->|"HTTPS + WSS"| Nginx["Nginx Reverse Proxy + SSL"]
    Nginx -->|"HTTP + WS 127.0.0.1:8000"| Auth["Auth Layer: PBKDF2-SHA256 + JWT HttpOnly Cookie + Rate Limit (auth.py)"]
    Auth -->|"/login & /api/auth/login"| FastAPI["FastAPI Web Server (main.py)"]

    FastAPI -->|"Protected Start / Pause / Stop"| Orch["MultiAgentOrchestrator (agents/orchestrator.py)"]
    FastAPI <-->|"Authenticated WebSocket /ws/live"| EventBus["LiveEventBus (event_bus.py)"]
    FastAPI -->|"Protected /api/status, /api/patterns, /api/audit-logs"| DB[("SQLite DB: findings, learned_patterns, users, auth_audit_logs")]

    Orch -->|"Live Telemetry & State"| EventBus
    Orch -->|"Concurrent Dispatch"| CodeAgent["CodeAuditAgent"]
    Orch -->|"Concurrent Dispatch"| ServerAgent["ServerMonitorAgent"]

    DB -.->|"Feeds Learned Patterns & Regex Signatures"| CodeAgent

    CodeAgent -->|"Function Calling"| CodeTools["Code Tools + run_security_tool"]
    ServerAgent -->|"Function Calling"| ServerTools["Server Tools + run_security_tool"]

    CodeTools -->|"If Missing: Auto-Install (pip/apt/go)"| Installer["ToolInstaller (tool_installer.py)"]
    ServerTools -->|"If Missing: Auto-Install (pip/apt/go)"| Installer
    Installer -->|"Live Install Logs"| EventBus

    CodeTools --> CodeOut["Code Audit Findings"]
    ServerTools --> ServerOut["Server Telemetry Findings"]

    CodeOut --> ReportAgent["ReportAgent (Correlation & Severity Scoring)"]
    ServerOut --> ReportAgent

    ReportAgent -->|"Save Unified Report"| DB
    ReportAgent -->|"Pass Findings"| Learner["PatternLearnerAgent (Extracts & Reinforces Patterns)"]
    Learner -->|"Upsert Bug Patterns + Regex"| DB
```

---

## Phase 3 Security Layer (`auth.py`)
- **Password Hashing:** `PBKDF2-HMAC-SHA256` with random 16-byte salt and 310,000 iterations (constant-time verification, zero native C build dependencies).
- **JWT + HttpOnly Session Cookie:** Signs HS256 JWT tokens stored in `HttpOnly`, `SameSite=Lax` cookies for the browser dashboard, and also accepts `Authorization: Bearer <token>` for API clients.
- **Full Endpoint & WebSocket Protection:** All `/api/*` control/status routes require valid authentication; `/ws/live` rejects unauthenticated clients with WebSocket close code `1008`.
- **Brute-Force Rate Limiting & Audit Trail:** Locks out repeated failed logins per IP (5 attempts / 5 min) and logs all logins, logouts, password changes, and Start/Pause/Stop commands in `auth_audit_logs`.

---

## VPS Setup (Ubuntu, No Docker)

```bash
git clone https://github.com/MahediIslamNadim/cyber-audit-agent.git
cd cyber-audit-agent

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
nano .env   # Set GEMINI_API_KEY, JWT_SECRET_KEY, ADMIN_USERNAME, ADMIN_PASSWORD

# When behind Nginx HTTPS, set COOKIE_SECURE=true in .env
uvicorn main:app --host 127.0.0.1 --port 8000
```
