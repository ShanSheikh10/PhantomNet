import asyncio
import json
import logging
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Dict, Any, Optional
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Query, Depends, Request, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from app.database.store import init_db, log_event, list_events
from app.filesystem.virtual_fs import seed_root
from app.llm.generator import MODEL
from app.terminal import execute
from app.security import (
    api_key_auth,
    rate_limit_dependency,
    session_store,
    get_session,
    create_session,
    log_security_event,
    SecurityEventType,
    llm_sanitizer,
    rate_limiter,
)
from app.telemetry import record_command as record_telemetry

logger = logging.getLogger("phantomnet.api")
DASHBOARD = Path(__file__).resolve().parents[1] / "dashboard" / "index.html"

# Legacy REST_SESSIONS dict - deprecated, use session_store instead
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
async def events(
    limit: int = Query(default=100, ge=1, le=1000),
    _: bool = Depends(api_key_auth.verify),
    _rate: None = Depends(rate_limit_dependency)
):
    return {"events": list_events(limit=limit)}


@app.post("/api/command")
async def run_command(
    payload: CommandRequest,
    request: Request,
    _rate: None = Depends(rate_limit_dependency)
):
    # Simulated command interpreter - no host OS shell is ever invoked
    # Sanitize command input
    try:
        sanitized_command = llm_sanitizer.sanitize_command_input(payload.command)
    except ValueError as e:
        log_security_event(
            SecurityEventType.INVALID_INPUT_REJECTED,
            payload.session_id,
            rate_limiter._get_client_ip(request),
            {"reason": str(e), "command": payload.command[:100]}
        )
        raise HTTPException(status_code=400, detail=str(e))

    session_id = payload.session_id
    client_ip = rate_limiter._get_client_ip(request)

    if session_id:
        # Use existing session
        session = session_store.get_session(session_id)
        if not session:
            log_security_event(
                SecurityEventType.SESSION_EXPIRED,
                session_id,
                client_ip,
                {"reason": "not_found_or_expired"}
            )
            raise HTTPException(status_code=404, detail="Session not found or expired")
    else:
        # Create new session
        session = session_store.create_session(client_ip=client_ip)
        session_id = session.session_id

    state = {"cwd": session.cwd, "closed": session.closed, "overlay": session.overlay}
    start_time = time.time()
    output = execute(sanitized_command, state)
    latency_ms = (time.time() - start_time) * 1000

    # Update session store
    session_store.update_session(session_id, cwd=state["cwd"], closed=state["closed"])

    # Persist overlay back to session data
    session = session_store.get_session(session_id)
    if session:
        session.overlay = state.get("overlay", session.overlay)

    # Sanitize output before logging/returning
    sanitized_output = llm_sanitizer.sanitize_llm_output(output)
    is_blocked = sanitized_output != output
    if is_blocked:
        log_security_event(
            SecurityEventType.LLM_OUTPUT_REDACTED,
            session_id,
            client_ip,
            {"original_length": len(output), "sanitized_length": len(sanitized_output)}
        )

    # Log to database (legacy)
    log_event(session_id, sanitized_command, state["cwd"], sanitized_output)

    # Record telemetry
    record_telemetry(
        session_id=session_id,
        command=sanitized_command,
        cwd=state["cwd"],
        output=sanitized_output,
        client_ip=client_ip,
        latency_ms=latency_ms,
        is_blocked=is_blocked,
        blocked_reason="output_sanitized" if is_blocked else "",
    )

    return {
        "session_id": session_id,
        "cwd": state["cwd"],
        "output": sanitized_output,
        "closed": state["closed"]
    }


@app.websocket("/ws/terminal")
async def terminal_socket(websocket: WebSocket):
    await websocket.accept()
    # Create session in store
    client_ip = websocket.client.host if websocket.client else "unknown"
    session = session_store.create_session(client_ip=client_ip)
    session_id = session.session_id
    state = {"cwd": session.cwd, "closed": session.closed, "overlay": session.overlay}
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

            # Sanitize command
            input_error = None
            try:
                sanitized_command = llm_sanitizer.sanitize_command_input(command)
            except ValueError as e:
                input_error = e
                log_security_event(
                    SecurityEventType.INVALID_INPUT_REJECTED,
                    session_id,
                    client_ip,
                    {"reason": str(e), "command": command[:100]}
                )
                output = f"phantomnet: {e}"
                sanitized_output = output
                latency_ms = 0
                is_blocked = True
            else:
                start_time = time.time()
                output = await asyncio.to_thread(execute, sanitized_command, state)
                latency_ms = (time.time() - start_time) * 1000
                sanitized_output = llm_sanitizer.sanitize_llm_output(output)
                is_blocked = sanitized_output != output
                if is_blocked:
                    log_security_event(
                        SecurityEventType.LLM_OUTPUT_REDACTED,
                        session_id,
                        client_ip,
                        {"original_length": len(output), "sanitized_length": len(sanitized_output)}
                    )

            # Update session
            session_store.update_session(session_id, cwd=state["cwd"], closed=state["closed"])

            # Persist overlay back to session data
            session = session_store.get_session(session_id)
            if session:
                session.overlay = state.get("overlay", session.overlay)

            log_event(session_id, sanitized_command, state["cwd"], sanitized_output)

            # Record telemetry
            if input_error:
                blocked_reason = "input_rejected"
            elif is_blocked:
                blocked_reason = "output_sanitized"
            else:
                blocked_reason = ""

            record_telemetry(
                session_id=session_id,
                command=sanitized_command,
                cwd=state["cwd"],
                output=sanitized_output,
                client_ip=client_ip,
                latency_ms=latency_ms,
                is_blocked=is_blocked,
                blocked_reason=blocked_reason,
            )

            await websocket.send_json({
                "type": "result",
                "session_id": session_id,
                "cwd": state["cwd"],
                "output": sanitized_output,
                "prompt": f"user@asterion-corp:{state['cwd']}$"
            })

            if state["closed"]:
                await websocket.close()
                break
    except WebSocketDisconnect:
        pass
    except Exception as exc:
        logger.error("[PhantomNet] Unexpected WebSocket error: %s", exc)


# =============================================================================
# Telemetry Summary Endpoint
# =============================================================================

@app.get("/api/telemetry/summary")
async def telemetry_summary(
    _: bool = Depends(api_key_auth.verify),
    _rate: None = Depends(rate_limit_dependency)
):
    """Get threat intelligence summary for dashboard."""
    from app.telemetry import get_telemetry_summary
    return get_telemetry_summary()
