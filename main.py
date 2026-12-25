import os
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.templating import Jinja2Templates
from dotenv import load_dotenv
from database import init_db, get_recent_findings, get_learned_patterns
from agents.orchestrator import MultiAgentOrchestrator

load_dotenv()
orchestrator = MultiAgentOrchestrator()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    if os.getenv("AUTO_START", "true").lower() == "true":
        orchestrator.start()
    yield
    orchestrator.stop()


app = FastAPI(title="Cybersecurity Multi-Agent Audit Platform", lifespan=lifespan)
templates = Jinja2Templates(directory="templates")


@app.get("/")
async def dashboard(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})


@app.post("/api/start")
async def start_agent():
    action = orchestrator.start()
    return {"action": action, "state": orchestrator.state, "iterations": orchestrator.iteration}


@app.post("/api/pause")
async def pause_agent():
    action = orchestrator.pause()
    return {"action": action, "state": orchestrator.state, "iterations": orchestrator.iteration}


@app.post("/api/stop")
async def stop_agent():
    action = orchestrator.stop()
    return {"action": action, "state": orchestrator.state, "iterations": orchestrator.iteration}


@app.get("/api/patterns")
async def list_patterns():
    return {"patterns": get_learned_patterns(limit=50)}


@app.get("/api/status")
async def get_status():
    patterns = get_learned_patterns(limit=25)
    return {
        "state": orchestrator.state,
        "activity": orchestrator.current_activity,
        "iterations": orchestrator.iteration,
        "last_run_at": orchestrator.last_run_at,
        "last_error": orchestrator.last_error,
        "agents": orchestrator.agent_statuses,
        "patterns": patterns,
        "patterns_count": len(patterns),
        "findings": get_recent_findings(limit=30),
    }
