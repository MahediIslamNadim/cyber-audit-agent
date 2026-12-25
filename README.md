# Cybersecurity Multi-Agent Audit Platform

A modular, continuous-loop Defensive Cybersecurity Multi-Agent platform with **Finding Deduplication (SHA-256 Fingerprinting)**, **False Positive Suppression & Regression Detection**, **Auto-Patch Unified Diff Generation**, **Web Setup Interface (`/setup`)**, **Universal LLM Router (`freellmapi` / Custom HTTP / Gemini)**, **Telegram Alerting & HITL Approvals**, **YAML Rule Engine**, **JWT Auth**, **Real-Time WebSocket Streaming**, **Adaptive Bug Pattern Learning**, and **Autonomous Tool Auto-Installation** — designed for 24/7 Ubuntu VPS deployment (no Docker).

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
    FastAPI -->|"False Positive / Resolved / Generate Patch"| DB[("SQLite DB: bug_issues, findings, learned_patterns, pending_actions, users")]

    ConfigMgr -.->|"Hot-Reload"| Router["Universal LLM Router (llm_router.py)"]
    ConfigMgr -.->|"Hot-Reload"| Orch

    Orch -->|"Concurrent Dispatch"| CodeAgent["CodeAuditAgent"]
    Orch -->|"Concurrent Dispatch"| ServerAgent["ServerMonitorAgent"]

    CodeAgent --> Router
    ServerAgent --> Router
    ReportAgent["ReportAgent"] --> Router
    Triage["FindingTriageAgent + AutoPatchAgent"] --> Router
    Learner["PatternLearnerAgent"] --> Router

    Router -->|"Primary (24/7 Free)"| FreeLLM["Self-Hosted freellmapi (/v1/chat/completions)"]
    Router -->|"Fallback 1"| CustomHTTP["Custom HTTP POST Endpoint"]
    Router -->|"Fallback 2"| GeminiAPI["Google Gemini API"]

    DB -.->|"Suppresses False Positives & Feeds Learned Patterns"| CodeAgent
    RuleEngine -.->|"Custom Code & Log Rules"| CodeAgent
    RuleEngine -.->|"Custom Log Rules"| ServerAgent

    CodeAgent --> ReportAgent
    ServerAgent --> ReportAgent
    ReportAgent --> Triage
    Triage -->|"SHA-256 Fingerprint Deduplication & Unified Diff"| DB
    Triage -->|"Only New / Regression Alerts"| Telegram["Telegram Bot Notifier"]
    ReportAgent --> Learner
    Learner -->|"Upsert Bug Patterns + Regex"| DB
```

---

## Finding Deduplication, False Positives & Auto-Patch Diffs (`agents/triage_patch_agent.py`)

- **Deterministic SHA-256 Fingerprinting:** Every extracted finding is hashed by `file_path + category + normalized_title` in `bug_issues`. Repeated cycles increment `occurrences` instead of creating duplicate cards or spamming Telegram.
- **False Positive Suppression:** Clicking **Mark False Positive** permanently suppresses that fingerprint from Telegram alerts and feeds it back to `CodeAuditAgent` so it stops re-reporting noise.
- **Regression Detection:** If a previously **Resolved** issue reappears in a later cycle, it is automatically reopened and flagged as a `REGRESSION` in the live WebSocket stream and Telegram.
- **Auto-Patch Unified Diffs:** Automatically generates minimal Unified Git Diff patches (`--- a/...`, `+++ b/...`) for new `HIGH` severity findings, and provides a one-click **Generate Auto-Patch Diff** + **Copy Patch** button on every issue card.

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

Log in at `/login`, click **⚙ Setup** to configure your `freellmapi` VPS / Custom HTTP / Gemini API and Telegram settings live from the browser, then click **Start / Resume**.
