# Cybersecurity Multi-Agent Audit Platform (World-Class Edition)

An enterprise-grade, continuous-loop Defensive Cybersecurity Multi-Agent platform designed to run 24/7 directly on an Ubuntu VPS (no Docker).

## World-Class Capabilities
1. **6-Agent Autonomous SOC Pipeline (`agents/`):**
   - `CodeAuditAgent` — OWASP Top 10, secret scanning, YAML rules, learned regex patterns & false-positive suppression.
   - `ServerMonitorAgent` — Ubuntu VPS log analysis (`auth.log`, Nginx), listening ports, top processes & HITL remediation proposals.
   - `ThreatIntelAgent` — Live **OSV.dev CVE scanning** (`requirements.txt` / `package.json`, no API key required) + **AbuseIPDB IP reputation** scoring.
   - `ReportAgent` — Correlates multi-agent telemetry into a unified severity-ranked report.
   - `FindingTriageAgent` & `AutoPatchAgent` — Deterministic **SHA-256 fingerprint deduplication**, **False Positive suppression**, **Regression detection**, and **Auto-Patch Unified Git Diff** generation.
   - `PatternLearnerAgent` — Extracts and reinforces reusable bug patterns + regex signatures into long-term SQLite memory.
2. **Universal LLM Router (`llm_router.py`):** Supports self-hosted **`freellmapi`** (OpenAI-compatible with native or ReAct JSON tool calling), **Custom HTTP POST** endpoints, and **Google Gemini API** with automatic failover + one-click **Copy for Gemini Pro** deep-dive prompts.
3. **Interactive Security Copilot (`/api/copilot/chat`):** Chat directly with the platform about open issues, CVEs, and patches right inside the Web Dashboard.
4. **Web Setup Interface (`/setup`):** Configure LLM providers, Threat Intel, Telegram, loop timings, and admin password live from your browser (auto-saves to `.env` with `chmod 600` and hot-reloads without restart).
5. **Security & Governance:** PBKDF2-SHA256 + JWT HttpOnly session auth, brute-force rate limiting, authenticated `/ws/live` WebSocket streaming, YAML Custom Rule Engine with hot-reload, Human-in-the-Loop Approve/Reject guardrails, and **SARIF 2.1.0 / JSON** enterprise export.
6. **Production Ops:** One-command Ubuntu VPS deployment (`deploy.sh`), `/health` endpoint, and automated `pytest` verification suite (`tests/test_core.py`).

---

## Visual System Architecture

```mermaid
flowchart TD
    User["Admin Browser"] -->|"HTTPS + WSS"| Nginx["Nginx Reverse Proxy + SSL"]
    Nginx -->|"HTTP + WS 127.0.0.1:8000"| Auth["Auth Layer: PBKDF2-SHA256 + JWT HttpOnly + Rate Limit"]
    Auth -->|"/login, / & /setup"| FastAPI["FastAPI Server (main.py + /health + /api/copilot/chat + /api/export/sarif)"]

    FastAPI -->|"Live .env Hot-Reload"| ConfigMgr["Web Setup Manager (config_manager.py)"]
    FastAPI -->|"Start / Pause / Stop"| Orch["MultiAgentOrchestrator"]
    FastAPI <-->|"Authenticated /ws/live"| EventBus["LiveEventBus (event_bus.py)"]
    FastAPI -->|"Hot-Reload & Create Rules"| RuleEngine["YAML Rule Engine (rules/*.yaml)"]
    FastAPI -->|"Approve / Reject"| Executor["HITL Action Executor"]
    FastAPI -->|"SARIF / JSON / Triage"| DB[("SQLite DB: bug_issues, findings, learned_patterns, pending_actions, users")]

    Orch --> CodeAgent["CodeAuditAgent"]
    Orch --> ServerAgent["ServerMonitorAgent"]
    Orch --> ThreatAgent["ThreatIntelAgent (OSV.dev CVEs + AbuseIPDB)"]

    CodeAgent --> Router["Universal LLM Router (freellmapi -> custom_http -> gemini)"]
    ServerAgent --> Router
    ThreatAgent --> Router
    ReportAgent["ReportAgent"] --> Router
    Triage["FindingTriageAgent + AutoPatchAgent"] --> Router
    Learner["PatternLearnerAgent"] --> Router

    CodeAgent --> ReportAgent
    ServerAgent --> ReportAgent
    ThreatAgent --> ReportAgent
    ReportAgent --> Triage
    Triage -->|"SHA-256 Dedup + Unified Diff"| DB
    Triage -->|"New / Regression Alerts Only"| Telegram["Telegram Bot Notifier"]
    ReportAgent --> Learner
    Learner -->|"Upsert Bug Patterns + Regex"| DB
```

---

## One-Command Ubuntu VPS Deployment (No Docker)

```bash
curl -fsSL https://raw.githubusercontent.com/MahediIslamNadim/cyber-audit-agent/main/deploy.sh -o deploy.sh
sudo bash deploy.sh your-domain.com
```

Or run locally / test:
```bash
git clone https://github.com/MahediIslamNadim/cyber-audit-agent.git
cd cyber-audit-agent
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
pytest -v
uvicorn main:app --host 127.0.0.1 --port 8000
```
