"""Standalone Windows launcher entrypoint for the PQVerify Streamlit app."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from streamlit.web import cli as stcli


def _bundle_dir() -> Path:
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))


def main() -> None:
    parser = argparse.ArgumentParser(description="PQVerify Desktop Launcher")
    parser.add_argument("--port", type=int, default=8501, help="Port for the local Streamlit server")
    parser.add_argument("--headless", action="store_true", help="Run without opening a browser window")
    args, _ = parser.parse_known_args()

    app_path = _bundle_dir() / "app.py"
    sys.argv = [
        "streamlit",
        "run",
        str(app_path),
        "--global.developmentMode=false",
        "--browser.gatherUsageStats=false",
        f"--server.port={args.port}",
        f"--server.headless={'true' if args.headless else 'false'}",
    ]
    raise SystemExit(stcli.main())


if __name__ == "__main__":
    main()
