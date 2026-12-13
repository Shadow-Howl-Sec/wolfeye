"""Run the dedicated WolfEye scheduler process."""

from __future__ import annotations

import logging
import signal
import threading

from app import create_app
from app.services.scheduler import start_scheduler, stop_scheduler


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    )
    app = create_app(inline_enabled=False)
    scheduler = start_scheduler(app)
    stopped = threading.Event()

    def request_shutdown(*_: object) -> None:
        stopped.set()

    signal.signal(signal.SIGINT, request_shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, request_shutdown)

    try:
        while scheduler.running and not stopped.wait(1):
            pass
    finally:
        stop_scheduler()


if __name__ == "__main__":
    main()
