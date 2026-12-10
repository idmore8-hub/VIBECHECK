#!/usr/bin/env python3
"""Launch the VibeRepair-Scan local web UI.

    python run.py            # serve UI on http://127.0.0.1:8080
    python run.py --port 9000

The UI binds to loopback by default; this is an operator tool, not a public
service.
"""
from __future__ import annotations

import argparse

import uvicorn


def main() -> None:
    ap = argparse.ArgumentParser(description="VibeRepair-Scan local server")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    args = ap.parse_args()
    uvicorn.run("app.main:app", host=args.host, port=args.port, reload=False)


if __name__ == "__main__":
    main()
