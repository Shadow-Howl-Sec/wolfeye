"""Run the dedicated WolfEye background worker."""

from __future__ import annotations

import logging
import signal
import threading

from app import create_app
from app.services.jobs import (
    make_process_id,
    process_next_job,
    recover_stale_jobs,
    update_heartbeat,
)


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    )
    app = create_app(inline_enabled=False)
    process_id = make_process_id("worker")
    stopped = threading.Event()

    def request_shutdown(*_: object) -> None:
        stopped.set()

    signal.signal(signal.SIGINT, request_shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, request_shutdown)

    with app.app_context():
        recover_stale_jobs(app.config.get("JOB_STALE_SECONDS", 300))
        update_heartbeat(process_id, "worker", "running")

    poll_seconds = max(0.1, float(app.config.get("WORKER_POLL_SECONDS", 1)))
    heartbeat_seconds = max(1, int(app.config.get("WORKER_HEARTBEAT_SECONDS", 10)))
    heartbeat_thread = threading.Thread(
        target=_heartbeat_loop,
        args=(app, process_id, stopped, heartbeat_seconds),
        name="wolfeye-worker-heartbeat",
        daemon=True,
    )
    heartbeat_thread.start()
    try:
        while not stopped.is_set():
            processed = process_next_job(app, process_id)
            if not processed:
                stopped.wait(poll_seconds)
    finally:
        stopped.set()
        heartbeat_thread.join(timeout=heartbeat_seconds + 1)
        with app.app_context():
            update_heartbeat(process_id, "worker", "stopped")


def _heartbeat_loop(
    app,
    process_id: str,
    stopped: threading.Event,
    interval_seconds: int,
) -> None:
    while not stopped.wait(interval_seconds):
        with app.app_context():
            update_heartbeat(process_id, "worker", "running")


if __name__ == "__main__":
    main()
