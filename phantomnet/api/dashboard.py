"""Optional read-only REST and WebSocket API for the PhantomNet dashboard."""

from fastapi import FastAPI, Query, WebSocket, WebSocketDisconnect
from fastapi import HTTPException, Request
from ipaddress import ip_address
from phantomnet.core.guard import check_and_audit

from phantomnet.core.config import DEFAULT_CONFIG, load_lab_config
from phantomnet.core.event_stream import events_after, snapshot_events
from phantomnet.core.telemetry import snapshot as telemetry_snapshot
from phantomnet.network.monitor import process_and_route_network_events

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


@app.post("/api/demo/safety-denial")
def dashboard_demo_safety_denial(request: Request):
    """Create one real denied safety-decision event from localhost only."""
    client = request.client
    try:
        try:
            is_loopback = (
                client is not None and ip_address(client.host).is_loopback
            )
        except ValueError:
            is_loopback = False

        if not is_loopback:
            raise HTTPException(status_code=403, detail="Localhost only")

        config = load_lab_config(DEFAULT_CONFIG)
        if config["lab"]["enabled"]:
            raise HTTPException(
                status_code=409,
                detail="Demo is available only while lab mode is disabled",
            )

        allowed = check_and_audit(
            target_is_configured=False,
            action="observe",
            config_path=DEFAULT_CONFIG,
            validated_config=config,
            raise_on_audit_failure=True,
        )
        if allowed:
            raise HTTPException(
                status_code=500,
                detail="Expected the disabled lab to deny this action",
            )
        return {"recorded": True, "decision": "denied"}
    except HTTPException:
        raise
    except (OSError, ValueError, TypeError, KeyError, RuntimeError) as exc:
        raise HTTPException(
            status_code=500, detail="Safety decision could not be recorded"
        ) from exc


@app.post("/api/demo/behavioral-analysis")
def dashboard_demo_behavioral_analysis(request: Request):
    """Run a fixed synthetic behavioral-analysis demo from localhost only."""
    client = request.client
    try:
        try:
            is_loopback = (
                client is not None and ip_address(client.host).is_loopback
            )
        except ValueError:
            is_loopback = False

        if not is_loopback:
            raise HTTPException(status_code=403, detail="Localhost only")

        config = load_lab_config(DEFAULT_CONFIG)
        if config["lab"]["enabled"]:
            raise HTTPException(
                status_code=409,
                detail="Demo is available only while lab mode is disabled",
            )

        # Fixed synthetic input. No observed commands or real network traffic.
        network_events = [
            {
                "event_type": "connection_attempt",
                "timestamp": "2026-11-02T00:00:00+00:00",
                "source_ip": "192.0.2.10",
                "destination_ip": "198.51.100.20",
                "protocol": "TCP",
                "source_port": 49152,
                "destination_port": 22,
            }
        ]
        behavior_events = [
            {"event_type": "directory_listing"},
            {"event_type": "service_discovery"},
            {"event_type": "secret_search"},
            {"event_type": "sudo_attempt"},
            {"event_type": "sensitive_file_access"},
        ]

        result = process_and_route_network_events(
            network_events,
            behavior_events=behavior_events,
        )
        analysis = result.get("behavior_analysis")
        if not isinstance(analysis, dict):
            raise RuntimeError("Behavioral analysis did not return a result")

        # Return aggregate fields only; never expose indicators or evidence.
        return {
            "recorded": True,
            "source": "synthetic_demo",
            "events_analyzed": analysis["events_analyzed"],
            "matched_events": analysis["matched_events"],
            "activity_categories": analysis["activity_categories"],
            "skill_estimate": analysis["skill_estimate"],
            "intent_assessment": analysis["intent_assessment"],
            "confidence": analysis["confidence"],
            "execution_performed": False,
            "mode": result["mode"],
        }
    except HTTPException:
        raise
    except (OSError, ValueError, TypeError, KeyError, RuntimeError) as exc:
        raise HTTPException(
            status_code=500,
            detail="Behavioral-analysis demo could not be recorded",
        ) from exc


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
