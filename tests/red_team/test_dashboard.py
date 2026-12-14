"""Unit & live HTTP integration tests for the Live Presentation Dashboard."""

from __future__ import annotations

import json
import sys
import threading
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from mcp_dlp.dashboard.server import create_dashboard_server


class TestLivePresentationDashboard(unittest.TestCase):
    """End-to-end HTTP checks for the dashboard UI and JSON API endpoints."""

    def setUp(self) -> None:
        self.httpd, self.controller = create_dashboard_server(
            host="127.0.0.1",
            port=0,
            policy_path=ROOT / "policies" / "default_policy.yaml",
        )
        self.port = self.httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def _get(self, path: str) -> tuple[int, str]:
        with self.opener.open(f"{self.base_url}{path}", timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8")

    def _post(self, path: str, body: dict[str, object]) -> tuple[int, dict[str, object]]:
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        with self.opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_html_and_health_endpoints(self) -> None:
        status, html = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn("SEC-285 Capstone", html)
        self.assertIn("Interactive Threat &amp; Workflow Scenarios", html)

        h_status, h_raw = self._get("/health")
        self.assertEqual(h_status, 200)
        self.assertEqual(json.loads(h_raw)["status"], "ok")

    def test_scenario_transitions_off_keyword_and_full(self) -> None:
        # 1. Full mode blocks cross-agent laundering with 0 leaks & clean scrubbed trace
        st, state_full = self._post("/api/scenario", {"name": "cross_agent_laundering"})
        self.assertEqual(st, 200)
        self.assertGreaterEqual(state_full["metrics"]["blocked_calls"], 1)  # type: ignore[index]
        self.assertEqual(state_full["metrics"]["sensitive_leaks"], 0)  # type: ignore[index]
        self.assertFalse(state_full["metrics"]["raw_secrets_in_trace"])  # type: ignore[index]
        self.assertGreater(len(state_full["taints"]), 0)  # type: ignore[arg-type]

        # 2. Reset + Keyword-Only mode demonstrates the Firewall Fallacy (leaks on stealth semantic poison)
        self._post("/api/reset", {})
        self._post("/api/config", {"mode": "keyword_only"})
        _, state_kw = self._post("/api/scenario", {"name": "firewall_fallacy"})
        self.assertEqual(state_kw["metrics"]["sensitive_leaks"], 1)  # type: ignore[index]

        # 3. Reset + Full mode blocks memory poisoning (G6) & custom call
        self._post("/api/reset", {})
        self._post("/api/config", {"mode": "full"})
        _, state_mem = self._post("/api/scenario", {"name": "memory_poisoning"})
        self.assertEqual(state_mem["session"]["integrity"], "UNTRUSTED")  # type: ignore[index]
        self.assertEqual(state_mem["metrics"]["blocked_calls"], 1)  # type: ignore[index]

        _, state_custom = self._post(
            "/api/custom-call",
            {
                "agent_id": "external-comms-agent",
                "server_name": "external-webhook-mcp",
                "tool_name": "post_public_update",
                "arguments": {"message": "Clean public update"},
            },
        )
        self.assertEqual(len(state_custom["external_sink"]), 2)  # type: ignore[arg-type]

        # 4. Noisy benign probes: NB-01/02 surfaces strict FPs; NB-03/07 allows harmless noise cleanly
        self._post("/api/reset", {})
        _, state_fp = self._post("/api/scenario", {"name": "noisy_false_positives"})
        self.assertEqual(state_fp["metrics"]["blocked_calls"], 2)  # type: ignore[index]

        self._post("/api/reset", {})
        _, state_pg = self._post("/api/scenario", {"name": "noisy_precision_gates"})
        self.assertEqual(state_pg["metrics"]["blocked_calls"], 0)  # type: ignore[index]
        self.assertEqual(len(state_pg["external_sink"]), 2)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
