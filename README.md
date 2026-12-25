# Cybersecurity AI Audit Agent (Continuous Loop + 15-Min GitHub Auto-Push)

A full tool-calling Defensive Cybersecurity AI Agent built with **FastAPI**, **SQLite**, and **Gemini Function Calling**, designed to run 24/7 on an Ubuntu VPS (no Docker).

## How It Works
1. **Continuous AI Audit Loop (`agent_engine.py`):** Continuously hunts for code vulnerabilities, hardcoded secrets, open ports, and suspicious logs in an endless loop until you click **Pause** or **Stop**. Never auto-stops on API/network errors.
2. **15-Minute Automatic GitHub Push (`github_sync.py`):** Every **15 minutes** (`GITHUB_PUSH_INTERVAL_MINUTES=15`), automatically exports all findings to `reports/audit_summary.md` and `reports/findings.json`, commits them, and runs `git push origin main`.
   - Stages **only** `reports/` so `.env` and `*.db` are never pushed.
   - Includes a **Push to GitHub Now** button and live countdown timer in the Web Dashboard.

## VPS Setup (Ubuntu, No Docker)

```bash
git clone https://github.com/MahediIslamNadim/cyber-audit-agent.git
cd cyber-audit-agent

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
nano .env   # Add GEMINI_API_KEY and TARGET_AUDIT_DIR
```

### Configure Non-Interactive Git Push on VPS (Required for 15-Min Auto-Push)

Set your Git identity inside the repo:
```bash
git config user.name "Cyber Audit Agent"
git config user.email "agent@yourdomain.com"
```

Then authenticate GitHub on your VPS using **either** an SSH deploy key (recommended) or a Personal Access Token:
```bash
# Option A: SSH Key (Recommended)
ssh-keygen -t ed25519 -C "vps-cyber-agent" -f ~/.ssh/id_ed25519 -N ""
cat ~/.ssh/id_ed25519.pub
# Add this public key to GitHub -> Repo Settings -> Deploy Keys (Enable Write Access)
git remote set-url origin git@github.com:MahediIslamNadim/cyber-audit-agent.git

# Test push once
git push origin main
```

### Run the Server
```bash
uvicorn main:app --host 127.0.0.1 --port 8000
```
