"""Transparent STDIO JSON-RPC proxy wrapper for local MCP servers.

Usage:
    python -m mcp_dlp.proxy.stdio_proxy \
        --server-name internal-hr-repo \
        --policy policies/default_policy.yaml \
        --session-id demo-session \
        -- python -m mcp_dlp.testbed.internal_server
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from mcp_dlp.auth.identity import AgentIdentityAuthority
from mcp_dlp.models import SessionContext
from mcp_dlp.policy.engine import PolicyEngine
from mcp_dlp.proxy.core import MCPSecurityProxy, make_jsonrpc_error
from mcp_dlp.taint.registry import (
    BaseTaintRegistry,
    CircuitBreakerTaintRegistry,
    InMemoryTaintRegistry,
    RedisTaintRegistry,
)


class StdioMCPProxyRunner:
    """Spawns a local STDIO MCP server and inspects newline-delimited JSON-RPC traffic."""

    def __init__(
        self,
        *,
        proxy: MCPSecurityProxy,
        server_name: str,
        server_cmd: list[str],
        session: SessionContext,
    ) -> None:
        self.proxy = proxy
        self.server_name = server_name
        self.server_cmd = server_cmd
        self.session = session

    def run(self) -> int:
        proc = subprocess.Popen(
            self.server_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            bufsize=1,
        )
        assert proc.stdin is not None and proc.stdout is not None

        def _send_to_child(message: dict[str, Any]) -> dict[str, Any]:
            proc.stdin.write(json.dumps(message) + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
            if not line:
                return make_jsonrpc_error(message.get("id"), "Upstream STDIO MCP server closed")
            return json.loads(line)

        try:
            for raw_line in sys.stdin:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    request = json.loads(line)
                except json.JSONDecodeError as exc:
                    err = make_jsonrpc_error(None, f"Invalid JSON-RPC frame: {exc}", code=-32700)
                    sys.stdout.write(json.dumps(err) + "\n")
                    sys.stdout.flush()
                    continue

                response, _, _ = self.proxy.forward(
                    request,
                    server_name=self.server_name,
                    session=self.session,
                    transport=_send_to_child,
                )
                sys.stdout.write(json.dumps(response) + "\n")
                sys.stdout.flush()
        finally:
            proc.terminate()
            proc.wait(timeout=5)
        return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Transparent STDIO MCP Security Proxy")
    parser.add_argument("--server-name", required=True, help="Logical server name in policy YAML")
    parser.add_argument("--policy", default="policies/default_policy.yaml", help="Path to policy YAML")
    parser.add_argument("--session-id", default="stdio-session", help="Shared session identifier")
    parser.add_argument("--agent-id", default="overprivileged-agent", help="Agent identity for RBAC")
    parser.add_argument(
        "--redis-url",
        default=os.environ.get("MCP_DLP_REDIS_URL", ""),
        help="Optional Redis URL for Global Taint Registry",
    )
    parser.add_argument(
        "--nhi-secret",
        default=os.environ.get("MCP_DLP_NHI_SECRET", ""),
        help="Optional shared secret for NHI token verification",
    )
    parser.add_argument("cmd", nargs=argparse.REMAINDER, help="Command after '--' to launch MCP server")
    args = parser.parse_args(argv)

    server_cmd = args.cmd[1:] if args.cmd and args.cmd[0] == "--" else args.cmd
    if not server_cmd:
        parser.error("Provide the target MCP server command after '--'")

    policy_engine = PolicyEngine.from_yaml(Path(args.policy))
    primary_registry: BaseTaintRegistry = (
        RedisTaintRegistry(args.redis_url) if args.redis_url else InMemoryTaintRegistry()
    )
    cb_cfg = policy_engine.config.circuit_breaker
    registry = CircuitBreakerTaintRegistry(
        primary_registry,
        failure_threshold=cb_cfg.failure_threshold,
        recovery_timeout_seconds=cb_cfg.recovery_timeout_seconds,
        local_cache_ttl_seconds=cb_cfg.local_cache_ttl_seconds,
    )
    authority = AgentIdentityAuthority(secret_key=args.nhi_secret) if args.nhi_secret else None
    proxy = MCPSecurityProxy(
        policy_engine=policy_engine,
        taint_registry=registry,
        identity_authority=authority,
    )
    token = (
        authority.issue_token(agent_id=args.agent_id, session_id=args.session_id)
        if authority is not None
        else ""
    )
    session = SessionContext(
        session_id=args.session_id,
        agent_id=args.agent_id,
        identity_token=token,
    )
    runner = StdioMCPProxyRunner(
        proxy=proxy,
        server_name=args.server_name,
        server_cmd=server_cmd,
        session=session,
    )
    return runner.run()


if __name__ == "__main__":
    raise SystemExit(main())
