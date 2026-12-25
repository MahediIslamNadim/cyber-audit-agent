# Cybersecurity Multi-Agent Audit Platform

A modular, continuous-loop Defensive Cybersecurity Multi-Agent platform with **Real-Time WebSocket Streaming**, **Adaptive Bug Pattern Learning**, and **Autonomous Tool Auto-Installation**, built with **FastAPI**, **SQLite**, and **Gemini Function Calling**, designed to run 24/7 directly on an Ubuntu VPS (no Docker) with **Start / Pause / Stop** web controls.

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

## Autonomous Tool Auto-Installer (`tool_installer.py`)

When any agent calls `run_security_tool(tool_name, args)` or `ensure_tool_installed(tool_name)`:
- Checks if the tool binary already exists in `PATH` (including Python `venv`, `~/.local/bin`, `~/go/bin`).
- If missing, **automatically installs it without asking for user permission**:
  - **Python tools (`pip` in venv, no sudo needed):** `bandit`, `semgrep`, `pip-audit`, `safety`, `flake8`, `detect-secrets`
  - **Ubuntu system tools (`apt-get`):** `nmap`, `whois`, `dig`, `ss`, `lsof`, `jq`, `rg` (ripgrep), `lynis`, `nikto`, `sqlmap`, `tcpdump`, `chkrootkit`, `rkhunter`
  - **Go tools (`go install`):** `nuclei`, `subfinder`, `httpx`, `ffuf`, `gobuster`
- Streams live installation progress directly to the WebSocket dashboard terminal.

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

# Optional: allow unattended `apt-get` auto-installs for the non-root `cyberagent` user
echo "cyberagent ALL=(ALL) NOPASSWD: /usr/bin/apt-get" | sudo tee /etc/sudoers.d/cyberagent-apt
sudo chmod 0440 /etc/sudoers.d/cyberagent-apt

uvicorn main:app --host 127.0.0.1 --port 8000
```
