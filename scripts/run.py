"""Cross-platform local launcher for WolfEye services."""

from __future__ import annotations

import argparse
import signal
import subprocess
import sys
import time
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the WolfEye Flask web service or scheduler."
    )
    parser.add_argument(
        "service",
        choices=("backend", "worker", "scheduler"),
        nargs="?",
        default="backend",
        help="Service to run (default: backend).",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind address.")
    parser.add_argument("--backend-port", type=int, default=5000)
    return parser


def command_for(service: str, args: argparse.Namespace) -> list[str]:
    if service == "backend":
        return [
            sys.executable,
            "-m",
            "flask",
            "--app",
            "app:create_app('development')",
            "run",
            "--host",
            args.host,
            "--port",
            str(args.backend_port),
        ]
    module = "scripts.worker" if service == "worker" else "scripts.scheduler"
    return [
        sys.executable,
        "-m",
        module,
    ]


def run(service: str, args: argparse.Namespace) -> int:
    processes: list[subprocess.Popen[bytes]] = []

    def stop_processes(*_: object) -> None:
        for process in processes:
            if process.poll() is None:
                process.terminate()
        for process in processes:
            if process.poll() is None:
                process.wait()

    signal.signal(signal.SIGINT, stop_processes)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, stop_processes)

    print(f"Starting {service}...", flush=True)
    processes.append(subprocess.Popen(command_for(service, args), cwd=PROJECT_ROOT))
    if service == "backend":
        print(f"Web console: http://{args.host}:{args.backend_port}", flush=True)

    try:
        while True:
            for process in processes:
                return_code = process.poll()
                if return_code is not None:
                    stop_processes()
                    return return_code
            time.sleep(0.5)
    except KeyboardInterrupt:
        stop_processes()
        return 0


def main() -> int:
    args = build_parser().parse_args()
    return run(args.service, args)


if __name__ == "__main__":
    raise SystemExit(main())
