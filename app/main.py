import asyncio
import json
import time
import uuid
from pathlib import Path
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.database.store import init_db, log_event, list_events
from app.filesystem.virtual_fs import seed_root
from app.terminal import execute

app = FastAPI(title="PhantomNet Honeypot", version="0.1.0")
DASHBOARD = Path(__file__).resolve().parents[1] / "dashboard" / "index.html"


class CommandRequest(BaseModel):
    command: str = Field(min_length=1, max_length=500)
    session_id: str | None = None


@app.on_event("startup")
def startup():
    init_db()
    seed_root()


@app.get("/", response_class=HTMLResponse)
def dashboard():
    if not DASHBOARD.exists():
        return HTMLResponse("<h1>PhantomNet</h1><p>dashboard/index.html is missing.</p>", status_code=500)
    return HTMLResponse(DASHBOARD.read_text(encoding="utf-8"))


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "phantomnet"}


@app.get("/api/events")
def events(limit: int = 100):
    return {"events": list_events(limit=limit)}


@app.post("/api/command")
def run_command(payload: CommandRequest):
    # Local demo endpoint: no OS shell is invoked; only allowlisted simulated commands run.
    session_id = payload.session_id or uuid.uuid4().hex[:12]
    state = {"cwd": "/", "closed": False}
    output = execute(payload.command, state)
    log_event(session_id, payload.command, state["cwd"], output)
    return {"session_id": session_id, "cwd": state["cwd"], "output": output}


@app.websocket("/ws/terminal")
async def terminal_socket(websocket: WebSocket):
    await websocket.accept()
    session_id = uuid.uuid4().hex[:12]
    state = {"cwd": "/", "closed": False}
    await websocket.send_json({
        "type": "welcome",
        "session_id": session_id,
        "prompt": f"user@asterion-corp:{state['cwd']}$"
    })
    try:
        while not state["closed"]:
            data = await websocket.receive_json()
            command = str(data.get("command", ""))[:500]
            output = await asyncio.to_thread(execute, command, state)
            log_event(session_id, command, state["cwd"], output)
            await websocket.send_json({
                "type": "result",
                "session_id": session_id,
                "cwd": state["cwd"],
                "output": output,
                "prompt": f"user@asterion-corp:{state['cwd']}$"
            })
    except WebSocketDisconnect:
        pass
