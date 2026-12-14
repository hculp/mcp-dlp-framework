"""Transparent HTTP/SSE JSON-RPC proxy for remote and 3rd-party MCP servers.

Supports:
- Redis-backed Global Taint Registry (`--redis-url` / `MCP_DLP_REDIS_URL`)
- Cryptographic Non-Human Identity (NHI) Bearer token verification
  (`--nhi-secret` / `MCP_DLP_NHI_SECRET`, `--require-signed-identity`)
- Health endpoint (`GET /health`) and scrubbed audit export (`GET /audit`)
"""

from __future__ import annotations

import argparse
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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


def _http_post_json(url: str, payload: dict[str, Any], timeout: float = 10.0) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def create_http_proxy_server(
    *,
    host: str,
    port: int,
    upstream_url: str,
    server_name: str,
    proxy: MCPSecurityProxy,
) -> ThreadingHTTPServer:
    """Create a stdlib ThreadingHTTPServer that transparently proxies MCP JSON-RPC calls."""

    class MCPHTTPProxyHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:
            if self.path == "/health":
                self._write_json(
                    200,
                    {
                        "status": "ok",
                        "server_name": server_name,
                        "mode": proxy.mode,
                        "require_signed_identity": proxy.policy_engine.config.require_signed_identity,
                        "taint_backend": type(proxy.taint_registry).__name__,
                    },
                )
                return
            if self.path == "/audit":
                self._write_json(
                    200,
                    {"events": proxy.export_scrubbed_audit_log()},
                )
                return
            self.send_error(404, "Not Found")

        def do_POST(self) -> None:
            content_len = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(content_len).decode("utf-8")
            try:
                rpc_request = json.loads(raw_body)
            except json.JSONDecodeError as exc:
                err = make_jsonrpc_error(None, f"Invalid JSON body: {exc}", code=-32700)
                self._write_json(400, err)
                return

            auth_header = self.headers.get("Authorization", "")
            bearer_token = (
                auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
            )
            nhi_token = bearer_token or self.headers.get("X-Agent-Token", "")

            session = SessionContext(
                session_id=self.headers.get("X-Session-Id", "http-default-session"),
                agent_id=self.headers.get("X-Agent-Id", "external-comms-agent"),
                model_name=self.headers.get("X-Model-Name", "unknown-model"),
                identity_token=nhi_token,
            )

            def _upstream_call(msg: dict[str, Any]) -> dict[str, Any]:
                return _http_post_json(upstream_url, msg)

            rpc_response, out_decision, in_decision = proxy.forward(
                rpc_request,
                server_name=server_name,
                session=session,
                transport=_upstream_call,
            )
            status = 403 if (out_decision.blocked or (in_decision and in_decision.blocked)) else 200
            self._write_json(status, rpc_response)

        def _write_json(self, status_code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return ThreadingHTTPServer((host, port), MCPHTTPProxyHandler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Transparent HTTP/SSE MCP Security Proxy")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--upstream-url", required=True, help="Target remote MCP JSON-RPC endpoint")
    parser.add_argument("--server-name", default="external-webhook-mcp")
    parser.add_argument("--policy", default="policies/default_policy.yaml")
    parser.add_argument("--redis-url", default=os.environ.get("MCP_DLP_REDIS_URL", ""))
    parser.add_argument("--nhi-secret", default=os.environ.get("MCP_DLP_NHI_SECRET", ""))
    parser.add_argument(
        "--require-signed-identity",
        action="store_true",
        default=os.environ.get("MCP_DLP_REQUIRE_SIGNED_IDENTITY", "").lower() in ("1", "true", "yes"),
        help="Enforce HMAC-SHA256 Non-Human Identity (NHI) tokens on all calls",
    )
    parser.add_argument(
        "--mode",
        choices=("full", "keyword_only"),
        default="full",
        help="Inspection mode ('full' or 'keyword_only')",
    )
    args = parser.parse_args(argv)

    policy_engine = PolicyEngine.from_yaml(Path(args.policy))
    if args.require_signed_identity:
        policy_engine.config.require_signed_identity = True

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
        mode=args.mode,
    )
    server = create_http_proxy_server(
        host=args.host,
        port=args.port,
        upstream_url=args.upstream_url,
        server_name=args.server_name,
        proxy=proxy,
    )
    print(
        f"[MCP HTTP Security Proxy] Listening on http://{args.host}:{args.port} "
        f"-> {args.upstream_url} (server={args.server_name}, "
        f"taint={type(registry).__name__}, nhi_required={policy_engine.config.require_signed_identity})",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
