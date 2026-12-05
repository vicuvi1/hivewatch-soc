"""Replay synthetic login observations through the normal HiveWatch pipeline."""

from __future__ import annotations

import argparse
import asyncio
import json
import tempfile
import time
from pathlib import Path

import uvicorn

from hivewatch.app import create_app
from hivewatch.config import Settings
from hivewatch.models import Event

SOURCE = "192.0.2.41"


async def replay(pipeline) -> dict:
    start = time.time() - 15
    for i in range(12):
        sensor, port = ("ssh", 2222) if i % 2 == 0 else ("telnet", 2323)
        alerts = await pipeline.ingest(Event(
            id=f"review-{i + 1:02}", sensor=sensor, event_type="login_failed",
            dst_port=port, src_ip=SOURCE, ts=start + i, simulated=True,
        ))
        if alerts:
            raise RuntimeError("Mixed-sensor control unexpectedly fired an alert")
    alerts = []
    for i in range(12, 16):
        alerts.extend(await pipeline.ingest(Event(
            id=f"review-{i + 1:02}", sensor="ssh", event_type="login_failed",
            dst_port=2222, src_ip=SOURCE, ts=start + i, simulated=True,
        )))
    stored = pipeline.store.recent_alerts()
    if len(alerts) != 1 or len(stored) != 1 or stored[0]["rule"] != "brute_force":
        raise RuntimeError("Expected exactly one stored SSH brute-force finding")
    finding = stored[0]
    if finding["evidence"]["observations"][-1]["event_id"] != "review-16":
        raise RuntimeError("Unexpected final evidence reference")
    return {"mixed_sensor_control_alerts": 0, "finding": finding}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serve", action="store_true", help="open the replay dashboard on localhost:8000")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="hivewatch-review-") as directory:
        cfg = Settings(
            mode="review", data_dir=Path(directory), dashboard_token="", geoip_enabled=False,
            abuseipdb_key="", telegram_token="", telegram_chat_id="",
        )
        app = create_app(cfg)
        pipeline = app.state.pipeline
        try:
            print(json.dumps(asyncio.run(replay(pipeline)), indent=2), flush=True)
            if args.serve:
                uvicorn.run(app, host="127.0.0.1", port=8000)
        finally:
            asyncio.run(pipeline.enricher.close())
            app.state.store.close()


if __name__ == "__main__":
    main()
