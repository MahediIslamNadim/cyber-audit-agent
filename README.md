# Cybersecurity Multi-Agent Audit Platform

A modular, continuous-loop Defensive Cybersecurity Multi-Agent platform with a **Universal LLM Router (`freellmapi` / Custom HTTP / Gemini)**, **Telegram Alerting & Human-in-the-Loop Approvals**, **YAML Custom Rule Engine**, **JWT/Session Security**, **Real-Time WebSocket Streaming**, **Adaptive Bug Pattern Learning**, and **Autonomous Tool Auto-Installation** — designed for 24/7 Ubuntu VPS deployment (no Docker).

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

    CodeAgent --> Router["Universal LLM Router (llm_router.py)"]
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

## Universal LLM Router (`llm_router.py`)

Configure any combination of LLM backends directly in `.env` with automatic failover:

### 1. Self-Hosted `freellmapi` / OpenAI-Compatible (`/v1/chat/completions`)
```env
LLM_PROVIDER=freellmapi
LLM_FALLBACK_ORDER=freellmapi,custom_http,gemini
FREELLM_BASE_URL=http://your-freellm-vps-ip:8000/v1
FREELLM_API_KEY=dummy-key
FREELLM_MODEL=gpt-4o-mini
FREELLM_NATIVE_TOOLS=false   # false = universal ReAct JSON tool calling (works on all proxies)
```

### 2. Custom HTTP POST Endpoint (Non-OpenAI APIs)
```env
LLM_PROVIDER=custom_http
CUSTOM_LLM_URL=https://your-custom-llm.example.com/api/generate
CUSTOM_LLM_API_KEY=your_token
CUSTOM_LLM_PROMPT_FIELD=prompt
CUSTOM_LLM_SYSTEM_FIELD=system
CUSTOM_LLM_RESPONSE_PATH=data.text
```

### 3. Google Gemini API (AI Studio)
```env
LLM_PROVIDER=gemini
GEMINI_API_KEY=your_gemini_api_key
GEMINI_MODEL=gemini-2.5-flash
```

### 4. One-Click Gemini Pro Deep-Dive
Every audit report card in the Web Dashboard includes a **Copy for Gemini Pro** button that copies a structured verification & patch prompt so you can analyze critical findings directly in your Gemini Pro subscription at zero API cost.

---

## VPS Setup (Ubuntu, No Docker)

```bash
git clone https://github.com/MahediIslamNadim/cyber-audit-agent.git
cd cyber-audit-agent

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
nano .env   # Configure FREELLM_BASE_URL (or CUSTOM_LLM_URL / GEMINI_API_KEY), JWT_SECRET_KEY, ADMIN_PASSWORD

uvicorn main:app --host 127.0.0.1 --port 8000
```
