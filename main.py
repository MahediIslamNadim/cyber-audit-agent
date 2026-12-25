from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.templating import Jinja2Templates
from database import init_db, get_recent_findings
from agent_engine import CyberAuditAgent

agent = CyberAuditAgent()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield
    agent.stop()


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


@app.get("/api/status")
async def get_status():
    return {
        "state": agent.state,
        "iterations": agent.iteration,
        "last_error": agent.last_error,
        "findings": get_recent_findings(limit=30),
    }
