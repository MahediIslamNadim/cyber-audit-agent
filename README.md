# Cybersecurity Multi-Agent Audit Platform

A modular, continuous-loop Defensive Cybersecurity Multi-Agent platform with a **Web Setup Interface (`/setup`)**, **Universal LLM Router (`freellmapi` / Custom HTTP / Gemini)**, **Telegram Alerting & Human-in-the-Loop Approvals**, **YAML Custom Rule Engine**, **JWT/Session Security**, **Real-Time WebSocket Streaming**, **Adaptive Bug Pattern Learning**, and **Autonomous Tool Auto-Installation** — designed for 24/7 Ubuntu VPS deployment (no Docker).

---

## Visual System Architecture

```mermaid
flowchart TD
    User["User Browser"] -->|"HTTPS + WSS"| Nginx["Nginx Reverse Proxy + SSL"]
    Nginx -->|"HTTP + WS 127.0.0.1:8000"| Auth["Auth Layer: PBKDF2-SHA256 + JWT HttpOnly Cookie + Rate Limit (auth.py)"]
    Auth -->|"/login, / & /setup"| FastAPI["FastAPI Web Server (main.py)"]

    FastAPI -->|"Live Config Save (.env)"| ConfigMgr["Web Setup Manager (config_manager.py)"]
    FastAPI -->|"Protected Start / Pause / Stop"| Orch["MultiAgentOrchestrator (agents/orchestrator.py)"]
    FastAPI <-->|"Authenticated WebSocket /ws/live"| EventBus["LiveEventBus (event_bus.py)"]
    FastAPI -->|"Hot-Reload & Create Rules"| RuleEngine["YAML Rule Engine (rule_engine.py + rules/*.yaml)"]
    FastAPI -->|"Approve / Reject Actions"| Executor["HITL Action Executor (action_executor.py)"]
    FastAPI -->|"Protected REST APIs"| DB[("SQLite DB: findings, learned_patterns, pending_actions, users, auth_audit_logs")]

    ConfigMgr -.->|"Hot-Reload Settings"| Router["Universal LLM Router (llm_router.py)"]
    ConfigMgr -.->|"Hot-Reload Loop & Toggles"| Orch

    Orch -->|"Live Telemetry & State"| EventBus
    Orch -->|"Concurrent Dispatch"| CodeAgent["CodeAuditAgent"]
    Orch -->|"Concurrent Dispatch"| ServerAgent["ServerMonitorAgent"]

    CodeAgent --> Router
    ServerAgent --> Router
    ReportAgent["ReportAgent"] --> Router
    Learner["PatternLearnerAgent"] --> Router

    Router -->|"Primary (24/7 Free)"| FreeLLM["Self-Hosted freellmapi (/v1/chat/completions)"]
    Router -->|"Fallback 1"| CustomHTTP["Custom HTTP POST Endpoint"]
    Router -->|"Fallback 2"| GeminiAPI["Google Gemini API"]

    RuleEngine -.->|"Custom Code & Log Rules"| CodeAgent
    RuleEngine -.->|"Custom Log Rules"| ServerAgent
    DB -.->|"Feeds Learned Patterns & Regex Signatures"| CodeAgent

    CodeAgent -->|"Native or ReAct JSON Tools"| CodeTools["Code Tools + scan_with_yaml_rules + run_security_tool"]
    ServerAgent -->|"Native or ReAct JSON Tools"| ServerTools["Server Tools + propose_remediation_action + run_security_tool"]

    ServerTools -->|"Queue High-Risk Action"| Executor
    Executor -->|"Approval Request"| Telegram["Telegram Bot Notifier (notifications.py)"]

    CodeTools -->|"If Missing: Auto-Install (pip/apt/go)"| Installer["ToolInstaller (tool_installer.py)"]
    ServerTools -->|"If Missing: Auto-Install (pip/apt/go)"| Installer

    CodeTools --> ReportAgent
    ServerTools --> ReportAgent
    ReportAgent -->|"Save Report"| DB
    ReportAgent -->|"HIGH / MEDIUM Alert"| Telegram
    ReportAgent --> Learner
    Learner -->|"Upsert Bug Patterns + Regex"| DB
```

---

## Web Setup Interface (`/setup`)

No manual SSH editing of `.env` required after initial install:
- Open **`/setup`** (or click **⚙ Setup** in the dashboard header) to configure everything from your browser:
  1. **Universal LLM Router:** Set `freellmapi` Base URL/Model/API Key, Custom HTTP POST endpoint, or Gemini API Key, configure fallback order, and test live with **Test LLM Connection**.
  2. **Audit Target & Loop Controls:** Set `TARGET_AUDIT_DIR`, `RULES_DIR`, loop delay, retry backoff, max tool steps, and toggle `CodeAuditAgent`, `ServerMonitorAgent`, `AUTO_INSTALL_TOOLS`, and `AUTO_START`.
  3. **Telegram & Firewall Guardrails:** Configure Bot Token, Chat ID, minimum severity, and `WHITELISTED_IPS`, and click **Send Test Telegram**.
  4. **Admin Account Security:** Change your admin password securely (`PBKDF2-SHA256`).
- Clicking **Save & Apply Live** writes securely to `.env` (`chmod 600`) and hot-reloads `LLMRouter` and `MultiAgentOrchestrator` immediately without restarting the VPS service. Secrets are masked in the UI and never leaked back to the browser.

---

## VPS Quick Start (Ubuntu, No Docker)

```bash
git clone https://github.com/MahediIslamNadim/cyber-audit-agent.git
cd cyber-audit-agent

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

uvicorn main:app --host 127.0.0.1 --port 8000
```

Log in at `http://your-domain/login` (check terminal logs on first run if `ADMIN_PASSWORD` was not pre-set in `.env`), then click **⚙ Setup** to finish configuring everything right in the browser.
