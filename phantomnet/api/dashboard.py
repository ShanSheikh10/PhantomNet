"""Optional read-only REST and WebSocket API for the PhantomNet dashboard."""

from fastapi import FastAPI, Query, WebSocket, WebSocketDisconnect

from phantomnet.core.config import DEFAULT_CONFIG, load_lab_config
from phantomnet.core.event_stream import events_after, snapshot_events
from phantomnet.core.telemetry import snapshot as telemetry_snapshot

app = FastAPI(
    title="PhantomNet Dashboard API",
    version="0.1.0",
    description="Read-only, redacted operational telemetry for an isolated lab.",
)


@app.get("/api/status")
def dashboard_status():
    try:
        config = load_lab_config(DEFAULT_CONFIG)
        valid = True
        lab_enabled = config["lab"]["enabled"]
    except (OSError, ValueError, TypeError, KeyError):
        valid = False
        lab_enabled = False

    return {
        "service": "phantomnet-dashboard",
        "config_valid": valid,
        "lab_enabled": lab_enabled,
        "event_source": "local_audit_events",
        "network_mode": "simulation_only",
        "live_attacker_capture": False,
    }


@app.get("/api/telemetry")
def dashboard_telemetry():
    return telemetry_snapshot()


@app.get("/api/events")
def dashboard_events(limit: int = Query(default=100, ge=1, le=500)):
    return {"events": snapshot_events(limit)}


@app.websocket("/ws/events")
async def dashboard_event_stream(websocket: WebSocket):
    await websocket.accept()
    cursor = 0
    try:
        while True:
            batch = events_after(cursor, limit=100)
            if batch:
                for event in batch:
                    await websocket.send_json(event)
                    cursor = event["id"]
            else:
                # Small polling interval; no background task or unbounded queue.
                import asyncio
                await asyncio.sleep(0.25)
    except WebSocketDisconnect:
        return
