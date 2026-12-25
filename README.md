# Cybersecurity Multi-Agent Audit Platform

A modular, continuous-loop Defensive Cybersecurity Multi-Agent platform with **YAML Custom Rule Engine (Phase 4)**, **JWT/Session Security (Phase 3)**, **Real-Time WebSocket Streaming (Phase 2)**, **Adaptive Bug Pattern Learning**, and **Autonomous Tool Auto-Installation**, built with **FastAPI**, **SQLite**, and **Gemini Function Calling** for 24/7 Ubuntu VPS deployment (no Docker).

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
    FastAPI -->|"Protected REST APIs"| DB[("SQLite DB: findings, learned_patterns, users, auth_audit_logs")]

    Orch -->|"Live Telemetry & State"| EventBus
    Orch -->|"Concurrent Dispatch"| CodeAgent["CodeAuditAgent"]
    Orch -->|"Concurrent Dispatch"| ServerAgent["ServerMonitorAgent"]

    RuleEngine -.->|"Custom Code & Log Rules"| CodeAgent
    RuleEngine -.->|"Custom Log Rules"| ServerAgent
    DB -.->|"Feeds Learned Patterns & Regex Signatures"| CodeAgent

    CodeAgent -->|"Function Calling"| CodeTools["Code Tools + scan_with_yaml_rules + run_security_tool"]
    ServerAgent -->|"Function Calling"| ServerTools["Server Tools + scan_logs_with_yaml_rules + run_security_tool"]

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

## Phase 4: Custom YAML Security Rule Engine (`rule_engine.py` + `rules/`)

Add or modify security detection rules without touching Python code:
- **`rules/owasp_web.yaml`** — Shell command injection, `eval`/`exec`, SQLi string formatting, unsafe `pickle`/`yaml.load`, DOM XSS sinks, weak crypto, debug mode.
- **`rules/secrets_and_config.yaml`** — `chmod 777`, hardcoded weak JWT secrets, disabled TLS verification.
- **`rules/server_logs.yaml`** — SSH brute-force probes, `sudo` auth failures, Nginx traversal/SQLi probes.
- **Hot-Reload & Dashboard Builder:** Create new rules directly from the Web Dashboard (`+ Add Custom Rule`) or drop `.yaml` files into `rules/` and click **Hot-Reload YAML** (`POST /api/rules/reload`).

### Custom Rule Format
```yaml
rules:
  - id: CUSTOM-NO-HARDCODED-TOKEN
    name: Hardcoded Internal API Token
    category: Secrets
    severity: HIGH
    target_type: code   # code | log
    extensions: [".py", ".js", ".env"]
    enabled: true
    patterns:
      - "INTERNAL_TOKEN\\s*=\\s*['\"][^'\"]{8,}['\"]"
    description: Detects hardcoded internal tokens in source code.
    remediation: Load tokens strictly from environment variables.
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
nano .env   # Set GEMINI_API_KEY, JWT_SECRET_KEY, ADMIN_USERNAME, ADMIN_PASSWORD

uvicorn main:app --host 127.0.0.1 --port 8000
```
