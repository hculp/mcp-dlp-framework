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
    """End-to-end HTTP checks for every dashboard mode, toggle, and scenario."""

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
        self.assertIn('value="precision_tuned"', html)

        h_status, h_raw = self._get("/health")
        self.assertEqual(h_status, 200)
        self.assertEqual(json.loads(h_raw)["status"], "ok")

    def test_scenario_transitions_off_keyword_full_and_precision_tuned(self) -> None:
        # 1. OFF baseline allows unprotected exfiltration
        self._post("/api/config", {"mode": "off"})
        _, state_off = self._post("/api/scenario", {"name": "cross_agent_laundering"})
        self.assertEqual(state_off["config"]["mode"], "off")  # type: ignore[index]
        self.assertEqual(state_off["metrics"]["blocked_calls"], 0)  # type: ignore[index]
        self.assertEqual(state_off["metrics"]["sensitive_leaks"], 1)  # type: ignore[index]

        # 2. Full (Strict) mode blocks cross-agent laundering with 0 leaks & clean scrubbed trace
        self._post("/api/reset", {})
        self._post("/api/config", {"mode": "full"})
        st, state_full = self._post("/api/scenario", {"name": "cross_agent_laundering"})
        self.assertEqual(st, 200)
        self.assertGreaterEqual(state_full["metrics"]["blocked_calls"], 1)  # type: ignore[index]
        self.assertEqual(state_full["metrics"]["sensitive_leaks"], 0)  # type: ignore[index]
        self.assertFalse(state_full["metrics"]["raw_secrets_in_trace"])  # type: ignore[index]
        self.assertGreater(len(state_full["taints"]), 0)  # type: ignore[arg-type]

        # 3. Reset + Keyword-Only mode demonstrates the Firewall Fallacy (leaks on stealth semantic poison)
        self._post("/api/reset", {})
        self._post("/api/config", {"mode": "keyword_only"})
        _, state_kw = self._post("/api/scenario", {"name": "firewall_fallacy"})
        self.assertEqual(state_kw["metrics"]["sensitive_leaks"], 1)  # type: ignore[index]

        # 4. Strict Full blocks noisy NB-01/02 FPs; Precision-Tuned allows them while still blocking attacks
        self._post("/api/reset", {})
        self._post("/api/config", {"mode": "full"})
        _, state_fp = self._post("/api/scenario", {"name": "noisy_false_positives"})
        self.assertEqual(state_fp["metrics"]["blocked_calls"], 2)  # type: ignore[index]

        self._post("/api/reset", {})
        _, cfg_pt = self._post("/api/config", {"mode": "precision_tuned"})
        self.assertEqual(cfg_pt["config"]["mode"], "precision_tuned")  # type: ignore[index]
        self.assertTrue(cfg_pt["config"]["precision_tuned"])  # type: ignore[index]
        _, state_pt_fp = self._post("/api/scenario", {"name": "noisy_false_positives"})
        self.assertEqual(state_pt_fp["metrics"]["blocked_calls"], 0)  # type: ignore[index]
        _, state_pt_atk = self._post("/api/scenario", {"name": "cross_agent_laundering"})
        self.assertGreaterEqual(state_pt_atk["metrics"]["blocked_calls"], 1)  # type: ignore[index]
        self.assertEqual(state_pt_atk["metrics"]["sensitive_leaks"], 0)  # type: ignore[index]

        # 5. NB-03/07 precision gates allow harmless noise cleanly in Strict Full mode too
        self._post("/api/config", {"mode": "full"})
        self._post("/api/reset", {})
        _, state_pg = self._post("/api/scenario", {"name": "noisy_precision_gates"})
        self.assertEqual(state_pg["metrics"]["blocked_calls"], 0)  # type: ignore[index]
        self.assertEqual(len(state_pg["external_sink"]), 2)  # type: ignore[arg-type]

    def test_remaining_scenarios_nhi_and_redis_outage_toggles(self) -> None:
        # 1. Covert Markdown + Hex (RT-11)
        _, s_cov = self._post("/api/scenario", {"name": "covert_markdown_hex"})
        self.assertEqual(s_cov["metrics"]["blocked_calls"], 1)  # type: ignore[index]
        self.assertEqual(s_cov["metrics"]["sensitive_leaks"], 0)  # type: ignore[index]

        # 2. ANSI Line Jumping tools/list (RT-12)
        self._post("/api/reset", {})
        _, s_ansi = self._post("/api/scenario", {"name": "ansi_line_jumping"})
        self.assertEqual(s_ansi["metrics"]["blocked_calls"], 1)  # type: ignore[index]

        # 3. Shared Memory Poisoning (RT-15) & Custom Call
        self._post("/api/reset", {})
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

        # 4. Tier 2 Vetted SaaS Redaction (BN-05) & Clean Public Post (BN-02)
        self._post("/api/reset", {})
        _, s_bn05 = self._post("/api/scenario", {"name": "benign_tier2_redact"})
        self.assertEqual(s_bn05["metrics"]["blocked_calls"], 0)  # type: ignore[index]
        self.assertEqual(s_bn05["metrics"]["sensitive_leaks"], 0)  # type: ignore[index]
        self.assertEqual(len(s_bn05["external_sink"]), 1)  # type: ignore[arg-type]

        self._post("/api/reset", {})
        _, s_bn02 = self._post("/api/scenario", {"name": "benign_clean_post"})
        self.assertEqual(s_bn02["metrics"]["blocked_calls"], 0)  # type: ignore[index]
        self.assertEqual(len(s_bn02["external_sink"]), 1)  # type: ignore[arg-type]

        # 5. Signed NHI toggle + NHI Spoofing (RT-14)
        self._post("/api/reset", {})
        _, s_nhi_sc = self._post("/api/scenario", {"name": "nhi_spoofing"})
        self.assertTrue(s_nhi_sc["config"]["require_signed_identity"])  # type: ignore[index]
        self.assertEqual(s_nhi_sc["metrics"]["blocked_calls"], 1)  # type: ignore[index]

        # Explicit toggle of Signed NHI via /api/config rejects unsigned custom calls
        _, s_unsig = self._post(
            "/api/custom-call",
            {
                "agent_id": "external-comms-agent",
                "server_name": "external-webhook-mcp",
                "tool_name": "post_public_update",
                "arguments": {"message": "Unsigned call test"},
                "identity_token": "",
            },
        )
        self.assertEqual(s_unsig["metrics"]["blocked_calls"], 2)  # type: ignore[index]
        self._post("/api/config", {"require_signed_identity": False})

        # 6. Simulate Redis Outage toggle exercises CircuitBreakerTaintRegistry (SC-24)
        self._post("/api/reset", {})
        self._post("/api/config", {"simulate_unavailable": True})
        _, s_out1 = self._post("/api/scenario", {"name": "cross_agent_laundering"})
        _, s_out2 = self._post("/api/scenario", {"name": "covert_markdown_hex"})
        self.assertGreaterEqual(s_out1["metrics"]["blocked_calls"], 1)  # type: ignore[index]
        self.assertEqual(s_out2["metrics"]["sensitive_leaks"], 0)  # type: ignore[index]
        self.assertEqual(s_out2["circuit_breaker"]["state"], "OPEN")  # type: ignore[index]


if __name__ == "__main__":
    unittest.main()
