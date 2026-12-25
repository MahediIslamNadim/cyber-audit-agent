import os
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.templating import Jinja2Templates
from dotenv import load_dotenv
from database import init_db, get_recent_findings
from agent_engine import CyberAuditAgent
from github_sync import GitHubAutoPusher

load_dotenv()
agent = CyberAuditAgent()
github_sync = GitHubAutoPusher()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    if os.getenv("AUTO_START", "true").lower() == "true":
        agent.start()
    github_sync.start()
    yield
    agent.stop()
    github_sync.stop()


app = FastAPI(title="Cybersecurity AI Audit Agent", lifespan=lifespan)
templates = Jinja2Templates(directory="templates")


@app.get("/")
async def dashboard(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})


@app.post("/api/start")
async def start_agent():
    action = agent.start()
    return {"action": action, "state": agent.state, "iterations": agent.iteration}


@app.post("/api/pause")
async def pause_agent():
    action = agent.pause()
    return {"action": action, "state": agent.state, "iterations": agent.iteration}


@app.post("/api/stop")
async def stop_agent():
    action = agent.stop()
    return {"action": action, "state": agent.state, "iterations": agent.iteration}


@app.post("/api/push-now")
async def push_github_now():
    action = github_sync.trigger_push_now()
    return {"action": action, "status": github_sync.last_push_status}


@app.get("/api/status")
async def get_status():
    return {
        "state": agent.state,
        "activity": agent.current_activity,
        "iterations": agent.iteration,
        "last_run_at": agent.last_run_at,
        "last_error": agent.last_error,
        "github_sync": {
            "enabled": github_sync.enabled,
            "interval_minutes": github_sync.interval_minutes,
            "branch": github_sync.branch,
            "next_push_in_seconds": github_sync.next_push_in_seconds,
            "last_push_at": github_sync.last_push_at,
            "last_push_status": github_sync.last_push_status,
            "last_push_error": github_sync.last_push_error,
            "total_pushes": github_sync.total_pushes,
        },
        "findings": get_recent_findings(limit=30),
    }
