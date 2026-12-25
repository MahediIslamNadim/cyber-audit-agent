# Cybersecurity Multi-Agent Audit Platform

A modular, continuous-loop Defensive Cybersecurity Multi-Agent platform with **Telegram Alerting & Human-in-the-Loop Approvals (Phase 5)**, **YAML Custom Rule Engine (Phase 4)**, **JWT/Session Security (Phase 3)**, **Real-Time WebSocket Streaming (Phase 2)**, **Adaptive Bug Pattern Learning**, and **Autonomous Tool Auto-Installation**, built with **FastAPI**, **SQLite**, and **Gemini Function Calling** for 24/7 Ubuntu VPS deployment (no Docker).

---

## Visual System Architecture

```mermaid
flowchart TD
    User["User Browser"] -->|"HTTPS + WSS"| Nginx["Nginx Reverse Proxy + SSL"]
    Nginx -->|"HTTP + WS 127.0.0.1:8000"| Auth["Auth Layer: PBKDF2-SHA256 + JWT HttpOnly Cookie + Rate Limit (auth.py)"]
    Auth -->|"/login & /api/auth/login"| FastAPI["FastAPI Web Server (main.py)"]

    FastAPI -->|"Protected Start / Pause / Stop"| Orch["MultiAgentOrchestrator (agents/orchestrator.py)"]
    FastAPI <-->|"Authenticated WebSocket /ws/live"| EventBus["LiveEventBus (event_bus.py)"]
    FastAPI -->|"Hot-Reload & Create Rules"| RuleEngine["YAML Rule Engine (rule_engine.py + rules/*.yaml)"]
    FastAPI -->|"Approve / Reject Actions"| Remediation["Human-in-the-Loop Executor (remediation.py)"]
    FastAPI -->|"Protected REST APIs"| DB[("SQLite DB: findings, learned_patterns, users, auth_audit_logs, pending_actions")]

    Orch -->|"Live Telemetry & State"| EventBus
    Orch -->|"Concurrent Dispatch"| CodeAgent["CodeAuditAgent"]
    Orch -->|"Concurrent Dispatch"| ServerAgent["ServerMonitorAgent"]

    RuleEngine -.->|"Custom Code & Log Rules"| CodeAgent
    RuleEngine -.->|"Custom Log Rules"| ServerAgent
    DB -.->|"Feeds Learned Patterns & Regex Signatures"| CodeAgent

    CodeAgent -->|"Function Calling"| CodeTools["Code Tools + scan_with_yaml_rules + run_security_tool"]
    ServerAgent -->|"Function Calling"| ServerTools["Server Tools + scan_logs_with_yaml_rules + propose_high_risk_action"]

    ServerTools -->|"Propose block_ip / reload_nginx"| Remediation
    Remediation -->|"Save Pending & Alert"| Telegram["Telegram Bot Notifier (notifier.py)"]
    Remediation -->|"On Admin Approve: Execute UFW / Nginx"| VPS["Ubuntu VPS Firewall & Services"]

    CodeTools -->|"If Missing: Auto-Install (pip/apt/go)"| Installer["ToolInstaller (tool_installer.py)"]
    ServerTools -->|"If Missing: Auto-Install (pip/apt/go)"| Installer
    Installer -->|"Live Install Logs"| EventBus

    CodeTools --> CodeOut["Code Audit Findings"]
    ServerTools --> ServerOut["Server Telemetry Findings"]

    CodeOut --> ReportAgent["ReportAgent (Correlation & Severity Scoring)"]
    ServerOut --> ReportAgent

    ReportAgent -->|"Save Unified Report"| DB
    ReportAgent -->|"HIGH / MEDIUM Alert"| Telegram
    ReportAgent -->|"Pass Findings"| Learner["PatternLearnerAgent (Extracts & Reinforces Patterns)"]
    Learner -->|"Upsert Bug Patterns + Regex"| DB
```

---

## Phase 5: Telegram Alerting & Human-in-the-Loop Approvals

### 1. Instant Telegram Notifications (`notifier.py`)
- Automatically sends a Telegram alert whenever an audit cycle produces a **HIGH** or **MEDIUM** severity finding (`TELEGRAM_MIN_SEVERITY=MEDIUM`).
- Also alerts you immediately whenever `ServerMonitorAgent` queues a high-risk remediation action needing your approval.
- Includes a **Test Telegram Alert** button directly in the Web Dashboard.

### 2. Human-in-the-Loop Approval Queue (`remediation.py`)
- High-risk VPS actions (`block_ip` via `ufw`, `unblock_ip`, `reload_nginx`) are **never** executed automatically.
- Instead, the agent queues them into `pending_actions` and displays **Approve & Execute** / **Reject** buttons on the dashboard.
- **Safety Guardrails:** Strictly validates IP addresses and blocks any attempt to touch `127.0.0.1`, `::1`, loopback, or any IP listed in `WHITELIST_IPS`.

---

## VPS Setup (Ubuntu, No Docker)

```bash
git clone https://github.com/MahediIslamNadim/cyber-audit-agent.git
cd cyber-audit-agent

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
nano .env   # Set GEMINI_API_KEY, JWT_SECRET_KEY, ADMIN_PASSWORD, TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID, WHITELIST_IPS

# Optional: allow non-root cyberagent user to run approved ufw/nginx actions & apt-get auto-installs
echo "cyberagent ALL=(ALL) NOPASSWD: /usr/bin/apt-get, /usr/sbin/ufw, /usr/sbin/nginx, /usr/bin/systemctl reload nginx" | sudo tee /etc/sudoers.d/cyberagent
sudo chmod 0440 /etc/sudoers.d/cyberagent

uvicorn main:app --host 127.0.0.1 --port 8000
```
