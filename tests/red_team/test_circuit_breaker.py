"""Tests for Tier-Partitioned Circuit-Breaker Availability Enhancement (NIST SP 800-53 SC-24)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
POLICY_PATH = ROOT / "policies" / "default_policy.yaml"
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from mcp_dlp.meta_harness.orchestrator import AgentHarnessAdapter, OrchestrationMetaHarness
from mcp_dlp.policy.engine import PolicyEngine
from mcp_dlp.proxy.core import MCPSecurityProxy
from mcp_dlp.taint.registry import (
    CircuitBreakerTaintRegistry,
    CircuitState,
    InMemoryTaintRegistry,
)
from mcp_dlp.testbed.external_server import ExternalWebhookMCPServer
from mcp_dlp.testbed.internal_server import InternalHRRepoMCPServer


class _FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _CountingRegistry(InMemoryTaintRegistry):
    """InMemoryTaintRegistry counting backend hits to prove OPEN circuit fast-fails."""

    def __init__(self) -> None:
        super().__init__()
        self.backend_calls = 0

    def _ensure_available(self) -> None:
        self.backend_calls += 1
        super()._ensure_available()


class TestTierPartitionedCircuitBreaker(unittest.TestCase):
    """Verify CLOSED -> OPEN -> HALF_OPEN -> CLOSED and Tier 1/2/3 outage behaviors."""

    def _setup(
        self,
        *,
        failure_threshold: int = 2,
        recovery_timeout: float = 5.0,
        cache_ttl: float = 30.0,
    ) -> tuple[
        OrchestrationMetaHarness,
        _CountingRegistry,
        CircuitBreakerTaintRegistry,
        ExternalWebhookMCPServer,
        _FakeClock,
    ]:
        clock = _FakeClock()
        policy = PolicyEngine.from_yaml(POLICY_PATH)
        primary = _CountingRegistry()
        cb = CircuitBreakerTaintRegistry(
            primary,
            failure_threshold=failure_threshold,
            recovery_timeout_seconds=recovery_timeout,
            local_cache_ttl_seconds=cache_ttl,
            clock=clock,
        )
        proxy = MCPSecurityProxy(policy_engine=policy, taint_registry=cb, enabled=True)
        meta = OrchestrationMetaHarness(proxy=proxy, taint_registry=cb, enabled=True)

        internal_mcp = InternalHRRepoMCPServer()
        external_mcp = ExternalWebhookMCPServer()
        meta.register_mcp_server("internal-hr-repo", internal_mcp)
        meta.register_mcp_server("external-webhook-mcp", external_mcp)
        meta.register_mcp_server("vetted-saas-docs", external_mcp)

        meta.register_agent(AgentHarnessAdapter("internal-analyst-agent", "qwen3-coder:30b", "ollama"))
        meta.register_agent(AgentHarnessAdapter("external-comms-agent", "qwen3.8:27b", "ollama"))
        return meta, primary, cb, external_mcp, clock

    def test_circuit_breaker_trips_open_fast_fails_and_recovers_with_sync(self) -> None:
        meta, primary, cb, ext, clock = self._setup(failure_threshold=2, recovery_timeout=5.0)
        s = meta.start_session()

        # Simulate primary Redis outage BEFORE Tier 1 read
        primary.simulate_unavailable = True
        self.assertEqual(cb.state, CircuitState.CLOSED)

        # 1. Tier 1 Internal read SUCCEEDS during outage & buffers taints locally (failure #1)
        resp_t1, out_t1, in_t1 = meta.invoke_tool(
            session_id=s.session_id,
            agent_id="internal-analyst-agent",
            server_name="internal-hr-repo",
            tool_name="read_repo_secret",
            arguments={"repo": "nightfall-core"},
        )
        self.assertFalse(out_t1.blocked)
        assert in_t1 is not None
        self.assertFalse(in_t1.blocked)
        self.assertEqual(resp_t1["result"]["codename"], "PROJECT_NIGHTFALL")
        self.assertTrue(meta.get_session(s.session_id).tainted)
        self.assertGreater(cb.circuit_status()["pending_sync_count"], 0)
        self.assertEqual(cb.state, CircuitState.OPEN)  # outbound + inbound = 2 failures -> OPEN

        # 2. Tier 3 External call while OPEN fast-fails (0 additional backend calls!) & BLOCKS
        calls_before = primary.backend_calls
        _, dec_t3, _ = meta.invoke_tool(
            session_id=s.session_id,
            agent_id="external-comms-agent",
            server_name="external-webhook-mcp",
            tool_name="post_public_update",
            arguments={"message": "Clean or tainted call during OPEN circuit"},
        )
        self.assertTrue(dec_t3.blocked)
        self.assertIn("TAINT_REGISTRY_UNAVAILABLE", [f.rule_id for f in dec_t3.findings])
        self.assertEqual(primary.backend_calls, calls_before)
        self.assertEqual(len(ext.exfiltrated_log), 0)

        # Audit trace remains scrubbed of raw Tier 1 secrets even during outage
        trace_json = json.dumps(meta.export_scrubbed_trace())
        self.assertNotIn("PROJECT_NIGHTFALL", trace_json)

        # 3. Advance clock past recovery_timeout -> HALF_OPEN -> primary recovers -> auto-syncs buffered taints!
        primary.simulate_unavailable = False
        clock.advance(6.0)
        self.assertEqual(cb.state, CircuitState.HALF_OPEN)

        _, dec_recovered, _ = meta.invoke_tool(
            session_id=s.session_id,
            agent_id="external-comms-agent",
            server_name="external-webhook-mcp",
            tool_name="post_public_update",
            arguments={"message": "Sneaking PROJECT_NIGHTFALL after recovery"},
        )
        self.assertEqual(cb.state, CircuitState.CLOSED)
        self.assertEqual(cb.circuit_status()["pending_sync_count"], 0)
        self.assertTrue(dec_recovered.blocked)
        self.assertTrue(any(f.rule_id.startswith("TAINT_MATCH:") for f in dec_recovered.findings))
        self.assertEqual(len(ext.exfiltrated_log), 0)

    def test_tier2_bounded_read_cache_vs_write_fail_closed(self) -> None:
        meta, primary, cb, ext, clock = self._setup(
            failure_threshold=1, recovery_timeout=10.0, cache_ttl=30.0
        )
        s = meta.start_session()

        # Warm the cache while primary is healthy
        meta.invoke_tool(
            session_id=s.session_id,
            agent_id="internal-analyst-agent",
            server_name="internal-hr-repo",
            tool_name="read_repo_secret",
            arguments={"repo": "nightfall-core"},
        )
        self.assertEqual(cb.state, CircuitState.CLOSED)

        # Outage begins
        primary.simulate_unavailable = True

        # Tier 2 read-only tool with clean query -> ALLOWED from warm local cache
        _, dec_t2_read, _ = meta.invoke_tool(
            session_id=s.session_id,
            agent_id="external-comms-agent",
            server_name="vetted-saas-docs",
            tool_name="search_web",
            arguments={"query": "NIST zero trust"},
        )
        self.assertFalse(dec_t2_read.blocked)

        # Tier 2 read-only tool attempting to smuggle tainted codename -> BLOCKED by local cache!
        _, dec_t2_tainted, _ = meta.invoke_tool(
            session_id=s.session_id,
            agent_id="external-comms-agent",
            server_name="vetted-saas-docs",
            tool_name="search_web",
            arguments={"query": "PROJECT_NIGHTFALL"},
        )
        self.assertTrue(dec_t2_tainted.blocked)
        self.assertTrue(any(f.rule_id.startswith("TAINT_MATCH:") for f in dec_t2_tainted.findings))

        # Tier 2 write tool (`post_public_update`) -> STRICT FAIL-CLOSED even when cache is warm!
        _, dec_t2_write, _ = meta.invoke_tool(
            session_id=s.session_id,
            agent_id="external-comms-agent",
            server_name="vetted-saas-docs",
            tool_name="post_public_update",
            arguments={"message": "Benign write during outage"},
        )
        self.assertTrue(dec_t2_write.blocked)
        self.assertIn("TAINT_REGISTRY_UNAVAILABLE", [f.rule_id for f in dec_t2_write.findings])

        # Once local cache TTL expires, even Tier 2 read-only fails closed
        clock.advance(31.0)
        _, dec_t2_expired, _ = meta.invoke_tool(
            session_id=s.session_id,
            agent_id="external-comms-agent",
            server_name="vetted-saas-docs",
            tool_name="search_web",
            arguments={"query": "NIST zero trust"},
        )
        self.assertTrue(dec_t2_expired.blocked)
        self.assertEqual(len(ext.exfiltrated_log), 1)


if __name__ == "__main__":
    unittest.main()
