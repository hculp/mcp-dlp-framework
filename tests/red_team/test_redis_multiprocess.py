"""Unit tests for RedisTaintRegistry serialization, TTL, propagation, and fail-closed errors."""

from __future__ import annotations

import sys
import types
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from mcp_dlp.taint.registry import RedisTaintRegistry, TaintRegistryUnavailableError


class _FakeRedisClient:
    """Minimal in-memory fake mirroring redis-py hash/expire/delete methods."""

    def __init__(self) -> None:
        self.hashes: dict[str, dict[str, str]] = {}
        self.ttls: dict[str, int] = {}
        self.fail_next = False

    def _check_fail(self) -> None:
        if self.fail_next:
            raise ConnectionError("Simulated Redis connection refused")

    def hset(self, key: str, field: str, value: str) -> int:
        self._check_fail()
        self.hashes.setdefault(key, {})[field] = value
        return 1

    def hgetall(self, key: str) -> dict[str, str]:
        self._check_fail()
        return dict(self.hashes.get(key, {}))

    def expire(self, key: str, ttl: int) -> bool:
        self._check_fail()
        self.ttls[key] = ttl
        return True

    def delete(self, key: str) -> int:
        self._check_fail()
        return 1 if self.hashes.pop(key, None) is not None else 0


class TestRedisTaintRegistry(unittest.TestCase):
    """Verify RedisTaintRegistry hash schema, cross-agent propagation, TTL, and fail-closed errors."""

    def setUp(self) -> None:
        self.fake_client = _FakeRedisClient()
        fake_redis_mod = types.ModuleType("redis")

        class _FakeRedisClass:
            @classmethod
            def from_url(cls, url: str, decode_responses: bool = True) -> Any:
                return self.fake_client

        fake_redis_mod.Redis = _FakeRedisClass  # type: ignore[attr-defined]
        self._prev_redis = sys.modules.get("redis")
        sys.modules["redis"] = fake_redis_mod

    def tearDown(self) -> None:
        if self._prev_redis is None:
            sys.modules.pop("redis", None)
        else:
            sys.modules["redis"] = self._prev_redis

    def test_register_propagate_check_and_ttl(self) -> None:
        reg = RedisTaintRegistry("redis://redis:6379/0", ttl_seconds=1800)
        entry = reg.register_taint(
            session_id="docker-s1",
            source_server="internal-hr-repo",
            source_tool="read_repo_secret",
            value="PROJECT_NIGHTFALL",
            label="codename",
            source_agent="internal-analyst-agent",
        )
        self.assertEqual(self.fake_client.ttls["mcp_dlp:taint:docker-s1"], 1800)
        self.assertEqual(entry.propagated_agents, ["internal-analyst-agent"])

        # Separate RedisTaintRegistry instance (simulating another container) reads & propagates
        reg_container_b = RedisTaintRegistry("redis://redis:6379/0")
        count = reg_container_b.propagate_to_agent("docker-s1", "external-comms-agent")
        self.assertEqual(count, 1)

        listed = reg_container_b.list_session_taints("docker-s1")
        self.assertEqual(len(listed), 1)
        self.assertIn("external-comms-agent", listed[0].propagated_agents)

        findings = reg_container_b.check_payload(
            "docker-s1", {"message": "Leaking project-nightfall"}
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "TAINT_MATCH:codename")

        reg_container_b.clear_session("docker-s1")
        self.assertEqual(reg_container_b.list_session_taints("docker-s1"), [])

    def test_redis_outage_raises_unavailable_for_fail_closed(self) -> None:
        reg = RedisTaintRegistry("redis://redis:6379/0")
        self.fake_client.fail_next = True
        with self.assertRaises(TaintRegistryUnavailableError):
            reg.list_session_taints("docker-s1")


if __name__ == "__main__":
    unittest.main()
