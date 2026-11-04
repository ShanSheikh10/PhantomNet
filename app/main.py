import asyncio
import json
import logging
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Dict, Any
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from app.database.store import init_db, log_event, list_events
from app.filesystem.virtual_fs import seed_root
from app.llm.generator import MODEL
from app.terminal import execute

logger = logging.getLogger("phantomnet.api")
DASHBOARD = Path(__file__).resolve().parents[1] / "dashboard" / "index.html"

# In-memory session tracking for REST interactions
REST_SESSIONS: Dict[str, Dict[str, Any]] = {}


class CommandRequest(BaseModel):
    command: str = Field(min_length=1, max_length=500)
    session_id: str | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    seed_root()
    yield


app = FastAPI(title="PhantomNet Honeypot", version="0.1.0", lifespan=lifespan)


@app.get("/", response_class=HTMLResponse)
def dashboard():
    if not DASHBOARD.exists():
        return HTMLResponse("<h1>PhantomNet</h1><p>dashboard/index.html is missing.</p>", status_code=500)
    return HTMLResponse(DASHBOARD.read_text(encoding="utf-8"))


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "service": "phantomnet",
        "version": "0.1.0",
        "configured_model": MODEL,
    }


@app.get("/api/events")
def events(limit: int = Query(default=100, ge=1, le=1000)):
    return {"events": list_events(limit=limit)}


@app.post("/api/command")
def run_command(payload: CommandRequest):
    # Simulated command interpreter - no host OS shell is ever invoked
    session_id = payload.session_id or uuid.uuid4().hex[:12]
    
    if session_id not in REST_SESSIONS:
        REST_SESSIONS[session_id] = {"cwd": "/", "closed": False}
    
    state = REST_SESSIONS[session_id]
    output = execute(payload.command, state)
    log_event(session_id, payload.command, state["cwd"], output)
    
    return {
        "session_id": session_id,
        "cwd": state["cwd"],
        "output": output,
        "closed": state["closed"]
    }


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
            message = await websocket.receive()
            if "text" not in message:
                continue

            raw_text = message["text"]
            try:
                data = json.loads(raw_text)
                command = str(data.get("command", ""))[:500]
            except (json.JSONDecodeError, TypeError):
                command = raw_text[:500]

            output = await asyncio.to_thread(execute, command, state)
            log_event(session_id, command, state["cwd"], output)
            
            await websocket.send_json({
                "type": "result",
                "session_id": session_id,
                "cwd": state["cwd"],
                "output": output,
                "prompt": f"user@asterion-corp:{state['cwd']}$"
            })

            if state["closed"]:
                await websocket.close()
                break
    except WebSocketDisconnect:
        pass
    except Exception as exc:
        logger.error("[PhantomNet] Unexpected WebSocket error: %s", exc)
