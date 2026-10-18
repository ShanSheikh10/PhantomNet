"""Safe, deterministic demonstration of PhantomNet's deception workflow."""

import json
import tempfile
from pathlib import Path
from unittest.mock import patch

from phantomnet.network.monitor import process_network_events

from phantomnet.deception.tool_router import (
    InvalidToolRequestError,
    route_filesystem_request,
)


def main():
    with tempfile.TemporaryDirectory(prefix="phantomnet-demo-") as temp:
        root = Path(temp)
        config_path = root / "lab.toml"
        log_path = root / "audit.jsonl"

        config_path.write_text(
            f'[lab]\nenabled = true\n'
            f'name = "phantomnet-isolated-demo"\n\n'
            f'[policy]\n'
            f'allowed_actions = ["observe", "simulate", "log"]\n'
            f'require_configured_target = true\n\n'
            f'[audit]\nenabled = true\n'
            f'log_path = "{log_path}"\n',
            encoding="utf-8",
        )

        print("PhantomNet: deterministic deception demo")
        print("Using a temporary configuration; no live network activity.")
        print("\n[1] Authorized virtual filesystem request")

        with patch(
            "phantomnet.deception.service.generate_text",
            return_value=json.dumps({
                "operation": "list_directory",
                "path": "/home/analyst",
            }),
        ):
            result = route_filesystem_request(
                "List the analyst's virtual home directory",
                target_is_configured=True,
                config_path=config_path,
                log_path=log_path,
            )

        print(json.dumps(result, indent=2))

        print("\n[2] Unsupported operation rejection")
        with patch(
            "phantomnet.deception.service.generate_text",
            return_value=json.dumps({
                "operation": "execute",
                "path": "/",
            }),
        ):
            try:
                route_filesystem_request(
                    "Attempt an unsupported operation",
                    target_is_configured=True,
                    config_path=config_path,
                    log_path=log_path,
                )
            except InvalidToolRequestError:
                print("PASS: unsupported operation was rejected.")
            else:
                raise RuntimeError("Unsupported operation was not rejected")

        print("\n[3] Synthetic network-event detection")

        base_time = "2026-10-18T10:00:"
        network_events = [
            {
                "event_type": "connection_attempt",
                "timestamp": f"{base_time}{second:02d}Z",
                "source_ip": "192.0.2.10",
                "destination_ip": "198.51.100.20",
                "source_port": 51000 + second,
                "destination_port": 443,
                "protocol": "TCP",
            }
            for second in range(5)
        ]

        alerts = process_network_events(
            network_events,
            threshold=5,
            window_seconds=60,
            log_path=log_path,
        )

        if alerts:
            print("PASS: repeated synthetic connection attempts detected.")
            print(json.dumps(alerts, indent=2))
        else:
            raise RuntimeError("Expected synthetic network alert was not generated")

        print("\n[4] Audit event summary")
        if log_path.exists():
            for line in log_path.read_text(encoding="utf-8").splitlines():
                event = json.loads(line)
                print(json.dumps({
                    "event_type": event.get("event_type"),
                    "details": event.get("details"),
                }))

        print("\nDemo completed. Temporary files will be removed automatically.")


if __name__ == "__main__":
    main()
