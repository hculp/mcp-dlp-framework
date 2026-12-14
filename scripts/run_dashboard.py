"""Launch the SEC-285 Capstone Live Presentation Dashboard.

Usage:
    python scripts/run_dashboard.py --port 8501
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from mcp_dlp.dashboard.server import create_dashboard_server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SEC-285 Capstone Live Presentation Dashboard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8501)
    args = parser.parse_args(argv)

    server, _ = create_dashboard_server(
        host=args.host,
        port=args.port,
        policy_path=ROOT / "policies" / "default_policy.yaml",
    )
    print(f"[SEC-285 Live Dashboard] Open http://{args.host}:{args.port} in your browser", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
