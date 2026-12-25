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
    FastAPI -->|"Approve / Reject Actions"| Executor["HITL Action Executor (action_executor.py)"]
    FastAPI -->|"Protected REST APIs"| DB[("SQLite DB: findings, learned_patterns, pending_actions, users, auth_audit_logs")]

    Orch -->|"Live Telemetry & State"| EventBus
    Orch -->|"Concurrent Dispatch"| CodeAgent["CodeAuditAgent"]
    Orch -->|"Concurrent Dispatch"| ServerAgent["ServerMonitorAgent"]

    RuleEngine -.->|"Custom Code & Log Rules"| CodeAgent
    RuleEngine -.->|"Custom Log Rules"| ServerAgent
    DB -.->|"Feeds Learned Patterns & Regex Signatures"| CodeAgent

    CodeAgent -->|"Function Calling"| CodeTools["Code Tools + scan_with_yaml_rules + run_security_tool"]
    ServerAgent -->|"Function Calling"| ServerTools["Server Tools + propose_remediation_action + run_security_tool"]

    ServerTools -->|"Queue High-Risk Action"| Executor
    Executor -->|"Save Pending / Executed"| DB
    Executor -->|"Approval Request"| Telegram["Telegram Bot Notifier (notifications.py)"]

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

## Phase 5: Telegram Alerts & Human-in-the-Loop Approvals

### 1. Instant Telegram Notifications (`notifications.py`)
- Automatically sends formatted Telegram alerts whenever a cycle completes with severity `>= TELEGRAM_MIN_SEVERITY` (`MEDIUM` or `HIGH`).
- Also alerts you immediately when `ServerMonitorAgent` queues a high-risk action awaiting your approval.
- Includes a **Test Telegram Alert** button (`POST /api/notifications/test`) directly on the dashboard.

### 2. Human-in-the-Loop Approve / Reject (`action_executor.py`)
- High-risk defensive remediations (`block_ip`, `unblock_ip`, `reload_nginx`, `kill_process`) are **never executed blindly**.
- `ServerMonitorAgent` queues proposals via `propose_remediation_action(...)` into `pending_actions`.
- Built-in safety guardrails prevent blocking loopback/private/whitelisted IPs (`WHITELISTED_IPS`) or terminating system PIDs (`<= 100`).
- Only after an authenticated admin clicks **Approve & Execute** in the dashboard is the command executed and recorded in `auth_audit_logs`.

---

## VPS Setup (Ubuntu, No Docker)

```bash
git clone https://github.com/MahediIslamNadim/cyber-audit-agent.git
cd cyber-audit-agent

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
nano .env   # Set GEMINI_API_KEY, JWT_SECRET_KEY, ADMIN_PASSWORD, TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID

# Optional: allow unattended apt-get & approved ufw/nginx actions for the non-root cyberagent user
echo "cyberagent ALL=(ALL) NOPASSWD: /usr/bin/apt-get, /usr/sbin/ufw, /usr/bin/systemctl reload nginx" | sudo tee /etc/sudoers.d/cyberagent
sudo chmod 0440 /etc/sudoers.d/cyberagent

uvicorn main:app --host 127.0.0.1 --port 8000
```
