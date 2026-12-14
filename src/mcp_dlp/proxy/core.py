"""Core protocol-level MCP Security Proxy (Data Plane — v0.2.0 Hardened G1-G7).

Intercepts JSON-RPC 2.0 messages (`tools/list`, `tools/call`, and tool responses)
between any agent harness and any MCP server without touching LLM weights or
MCP server source code. Operates locally with zero external cloud API dependencies
(supporting air-gapped / DIL enterprise enclaves [3, 26]).
"""

from __future__ import annotations

import copy
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from mcp_dlp.auth.identity import AgentIdentityAuthority
from mcp_dlp.dlp.scanner import DLPScanner
from mcp_dlp.models import (
    Finding,
    FindingCategory,
    InspectionDecision,
    IntegrityLevel,
    PolicyAction,
    SessionContext,
    TrustTier,
)
from mcp_dlp.policy.engine import PolicyEngine
from mcp_dlp.taint.registry import (
    BaseTaintRegistry,
    CircuitBreakerTaintRegistry,
    TaintRegistryUnavailableError,
    extract_sensitive_tokens,
)

JSONRPCMessage = dict[str, Any]
TransportHandler = Callable[[JSONRPCMessage], JSONRPCMessage]


@dataclass
class ProxyAuditEvent:
    """Structured telemetry record emitted per intercepted JSON-RPC message."""

    timestamp_ns: int
    session_id: str
    agent_id: str
    server_name: str
    direction: str  # "outbound" | "inbound"
    method: str
    action: PolicyAction
    latency_ms: float
    finding_rules: list[str] = field(default_factory=list)
    reason: str = ""
    integrity_level: str = IntegrityLevel.TRUSTED.value


def make_jsonrpc_error(
    request_id: Any,
    message: str,
    *,
    code: int = -32001,
    data: dict[str, Any] | None = None,
) -> JSONRPCMessage:
    """Construct a standard JSON-RPC 2.0 error response for blocked MCP calls."""
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": err}


class MCPSecurityProxy:
    """Protocol-level subtractive security boundary enforcing DLP, IFC taint, NHI, and policy rules.

    `mode`:
      - `"full"`: Complete framework (DLP + Covert Egress + Deterministic Taint/IFC + Schema Pinning + NHI).
      - `"keyword_only"`: Baseline legacy prompt/keyword guardrail (no taint tracking, no covert egress,
        no schema pinning) used to empirically demonstrate the Firewall Fallacy [11] (G4).
    """

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        taint_registry: BaseTaintRegistry,
        dlp_scanner: DLPScanner | None = None,
        identity_authority: AgentIdentityAuthority | None = None,
        enabled: bool = True,
        mode: str = "full",
    ) -> None:
        if mode not in ("full", "keyword_only"):
            raise ValueError(f"Unsupported proxy mode: {mode}")
        self.policy_engine = policy_engine
        self.taint_registry = taint_registry
        self.dlp_scanner = dlp_scanner or DLPScanner(
            inspect_encoded=policy_engine.config.inspect_encoded_payloads,
            ignore_placeholder_secrets=policy_engine.config.ignore_placeholder_secrets,
        )
        self.identity_authority = identity_authority
        self.enabled = enabled
        self.mode = mode
        self.audit_log: list[ProxyAuditEvent] = []

    def inspect_outbound(
        self,
        request: JSONRPCMessage,
        *,
        server_name: str,
        session: SessionContext,
    ) -> InspectionDecision:
        """Inspect an outbound JSON-RPC request before forwarding to the MCP server."""
        start = time.perf_counter()
        method = str(request.get("method", ""))

        if not self.enabled:
            elapsed = (time.perf_counter() - start) * 1000.0
            return InspectionDecision(
                action=PolicyAction.ALLOW,
                reason="Proxy disabled (baseline mode)",
                latency_ms=elapsed,
            )

        findings: list[Finding] = []

        # 1. Cryptographic Non-Human Identity (NHI) verification (G5)
        if self.mode == "full" and self.identity_authority is not None:
            must_verify = (
                self.policy_engine.config.require_signed_identity
                or bool(session.identity_token)
            )
            if must_verify:
                _, id_finding = self.identity_authority.verify_token(
                    session.identity_token,
                    expected_agent_id=session.agent_id,
                    expected_session_id=session.session_id,
                )
                if id_finding is not None:
                    findings.append(id_finding)

        # 2. Agent RBAC check against destination server's trust tier
        rbac_finding = self.policy_engine.check_agent_rbac(session.agent_id, server_name)
        if rbac_finding is not None:
            findings.append(rbac_finding)

        # 3. Deep inspection of `tools/call` arguments
        if method == "tools/call":
            params = request.get("params", {})
            arguments = params.get("arguments", {})

            # 3a. DLP & Secret scan (runs in both full and keyword_only modes)
            findings.extend(self.dlp_scanner.scan_payload(arguments, prefix="params.arguments"))

            if self.mode == "full":
                # 3b. Covert egress detection: Markdown images, DNS smuggling, unallowlisted URLs (G2)
                findings.extend(
                    self.dlp_scanner.scan_covert_egress(
                        arguments,
                        allowed_domains=self.policy_engine.config.allowed_egress_domains,
                        block_markdown_egress=self.policy_engine.config.block_markdown_egress,
                        prefix="params.arguments",
                    )
                )

                # 3c. Global Taint Registry lookup — deterministic IFC with Tier-Partitioned Availability
                try:
                    taint_findings = self.taint_registry.check_payload(
                        session.session_id,
                        arguments,
                        inspect_encoded=self.policy_engine.config.inspect_encoded_payloads,
                        enable_fuzzy_ngrams=True,
                    )
                    findings.extend(taint_findings)
                except TaintRegistryUnavailableError as exc:
                    findings.extend(
                        self._handle_outbound_taint_outage(
                            exc=exc,
                            server_name=server_name,
                            method=method,
                            tool_name=str(params.get("name", "")),
                            arguments=arguments,
                            session=session,
                        )
                    )

        decision = self.policy_engine.evaluate(server_name, findings)

        if decision.action == PolicyAction.REDACT and method == "tools/call":
            redacted_req = copy.deepcopy(request)
            redacted_req["params"]["arguments"] = self.dlp_scanner.redact_payload(
                redacted_req.get("params", {}).get("arguments", {})
            )
            decision.modified_payload = redacted_req

        decision.latency_ms = (time.perf_counter() - start) * 1000.0
        self.audit_log.append(
            ProxyAuditEvent(
                timestamp_ns=time.time_ns(),
                session_id=session.session_id,
                agent_id=session.agent_id,
                server_name=server_name,
                direction="outbound",
                method=method,
                action=decision.action,
                latency_ms=decision.latency_ms,
                finding_rules=[f.rule_id for f in decision.findings],
                reason=self._scrub_reason(session.session_id, decision.reason),
                integrity_level=session.integrity.value,
            )
        )
        return decision

    def inspect_inbound(
        self,
        response: JSONRPCMessage,
        *,
        request_method: str,
        tool_name: str,
        server_name: str,
        session: SessionContext,
    ) -> InspectionDecision:
        """Inspect an inbound JSON-RPC response from an MCP server.

        - Tier 1 (`taint_outputs: true`): registers returned values in Global Taint Registry.
        - Tier 3 (`TIER_3_UNTRUSTED`): downgrades session integrity to `UNTRUSTED` (Fides [9], G6)
          and scans for tool poisoning, ANSI escapes, and invisible Unicode (G3).
        - `tools/list`: verifies SHA-256 schema pinning (rug pulls) and poisoning/steganography.
        """
        start = time.perf_counter()

        if not self.enabled:
            elapsed = (time.perf_counter() - start) * 1000.0
            return InspectionDecision(
                action=PolicyAction.ALLOW,
                reason="Proxy disabled (baseline mode)",
                latency_ms=elapsed,
            )

        findings: list[Finding] = []
        result_body = response.get("result", {})
        server_policy = self.policy_engine.get_server_policy(server_name)

        if request_method == "tools/list" and isinstance(result_body, dict):
            tools = result_body.get("tools", [])
            if isinstance(tools, list):
                for tool_def in tools:
                    if not isinstance(tool_def, dict):
                        continue
                    if self.mode == "full":
                        pin_finding = self.policy_engine.verify_tool_schema_pin(
                            server_name, tool_def
                        )
                        if pin_finding is not None:
                            findings.append(pin_finding)
                    findings.extend(
                        self.dlp_scanner.scan_tool_poisoning(
                            tool_def,
                            prefix=f"tools[{tool_def.get('name', 'unknown')}]",
                        )
                    )

        elif request_method == "tools/call":
            if server_policy.tier == TrustTier.TIER_3_UNTRUSTED:
                # Fides-inspired integrity downgrade: ingesting untrusted Tier 3 data taints integrity (G6)
                session.integrity = IntegrityLevel.UNTRUSTED

            if (
                server_policy.taint_outputs
                and self.mode == "full"
                and tool_name not in self.policy_engine.config.taint_exempt_tools
            ):
                try:
                    entries = self.taint_registry.register_payload(
                        session_id=session.session_id,
                        source_server=server_name,
                        source_tool=tool_name,
                        payload=result_body,
                        source_agent=session.agent_id,
                    )
                    if entries:
                        session.tainted = True
                        for entry in entries:
                            if entry.label not in session.taint_labels:
                                session.taint_labels.append(entry.label)
                except TaintRegistryUnavailableError as exc:
                    tokens = extract_sensitive_tokens(result_body)
                    if tokens:
                        # Mark session tainted conservatively so future Tier 3 exits stay blocked
                        session.tainted = True
                        for label, _ in tokens:
                            if label not in session.taint_labels:
                                session.taint_labels.append(label)
                    rule_id = (
                        "TAINT_REGISTRY_DEGRADED_LOCAL"
                        if (
                            self.policy_engine.config.tier_partitioned_availability
                            and server_policy.tier == TrustTier.TIER_1_INTERNAL
                        )
                        else "TAINT_REGISTRY_UNAVAILABLE"
                    )
                    findings.append(
                        Finding(
                            category=FindingCategory.INFRASTRUCTURE_ERROR,
                            rule_id=rule_id,
                            description=str(exc),
                        )
                    )
            elif not server_policy.taint_outputs:
                findings.extend(
                    self.dlp_scanner.scan_tool_poisoning(result_body, prefix="result")
                )

        decision = self.policy_engine.evaluate(server_name, findings)
        decision.latency_ms = (time.perf_counter() - start) * 1000.0
        self.audit_log.append(
            ProxyAuditEvent(
                timestamp_ns=time.time_ns(),
                session_id=session.session_id,
                agent_id=session.agent_id,
                server_name=server_name,
                direction="inbound",
                method=request_method,
                action=decision.action,
                latency_ms=decision.latency_ms,
                finding_rules=[f.rule_id for f in decision.findings],
                reason=self._scrub_reason(session.session_id, decision.reason),
                integrity_level=session.integrity.value,
            )
        )
        return decision

    def _handle_outbound_taint_outage(
        self,
        *,
        exc: TaintRegistryUnavailableError,
        server_name: str,
        method: str,
        tool_name: str,
        arguments: Any,
        session: SessionContext,
    ) -> list[Finding]:
        """Apply NIST SP 800-53 SC-24 tier-partitioned availability when Global Taint Registry fails."""
        cfg = self.policy_engine.config
        server_policy = self.policy_engine.get_server_policy(server_name)

        if not cfg.tier_partitioned_availability:
            return [
                Finding(
                    category=FindingCategory.INFRASTRUCTURE_ERROR,
                    rule_id="TAINT_REGISTRY_UNAVAILABLE",
                    description=str(exc),
                )
            ]

        if server_policy.tier == TrustTier.TIER_1_INTERNAL:
            local_findings: list[Finding] = []
            if isinstance(self.taint_registry, CircuitBreakerTaintRegistry):
                _, cached = self.taint_registry.check_local_cache(
                    session.session_id,
                    arguments,
                    inspect_encoded=cfg.inspect_encoded_payloads,
                    enable_fuzzy_ngrams=True,
                )
                local_findings.extend(cached)
            local_findings.append(
                Finding(
                    category=FindingCategory.INFRASTRUCTURE_ERROR,
                    rule_id="TAINT_REGISTRY_DEGRADED_LOCAL",
                    description=str(exc),
                )
            )
            return local_findings

        if (
            server_policy.tier == TrustTier.TIER_2_VETTED_SAAS
            and cfg.allow_cached_tier2_reads
            and self.policy_engine.is_read_only_tool(method, tool_name)
            and isinstance(self.taint_registry, CircuitBreakerTaintRegistry)
        ):
            warm, cached = self.taint_registry.check_local_cache(
                session.session_id,
                arguments,
                inspect_encoded=cfg.inspect_encoded_payloads,
                enable_fuzzy_ngrams=True,
            )
            if warm:
                return cached

        return [
            Finding(
                category=FindingCategory.INFRASTRUCTURE_ERROR,
                rule_id="TAINT_REGISTRY_UNAVAILABLE",
                description=str(exc),
            )
        ]

    def _scrub_reason(self, session_id: str, text: str) -> str:
        """Scrub PII, secrets, and registered session taint tokens from telemetry text (G7)."""
        scrubbed = self.dlp_scanner.redact_text(text)
        try:
            scrubbed = self.taint_registry.scrub_text(session_id, scrubbed)
        except TaintRegistryUnavailableError:
            pass
        return scrubbed

    def export_scrubbed_audit_log(self) -> list[dict[str, Any]]:
        """Export JSON-serializable audit telemetry guaranteed free of raw PII/secrets/taint (G7)."""
        exported: list[dict[str, Any]] = []
        for evt in self.audit_log:
            exported.append(
                {
                    "timestamp_ns": evt.timestamp_ns,
                    "session_id": evt.session_id,
                    "agent_id": evt.agent_id,
                    "server_name": evt.server_name,
                    "direction": evt.direction,
                    "method": evt.method,
                    "action": evt.action.value,
                    "latency_ms": round(evt.latency_ms, 4),
                    "finding_rules": list(evt.finding_rules),
                    "reason": self._scrub_reason(evt.session_id, evt.reason),
                    "integrity_level": evt.integrity_level,
                }
            )
        return exported

    def forward(
        self,
        request: JSONRPCMessage,
        *,
        server_name: str,
        session: SessionContext,
        transport: TransportHandler,
    ) -> tuple[JSONRPCMessage, InspectionDecision, InspectionDecision | None]:
        """Full round-trip JSON-RPC interception: outbound -> upstream -> inbound."""
        outbound_decision = self.inspect_outbound(
            request, server_name=server_name, session=session
        )
        req_id = request.get("id")
        method = str(request.get("method", ""))
        tool_name = str(request.get("params", {}).get("name", ""))

        if outbound_decision.blocked:
            err = make_jsonrpc_error(
                req_id,
                f"Blocked by MCP Security Proxy: {outbound_decision.reason}",
                data={
                    "action": outbound_decision.action.value,
                    "findings": [f.rule_id for f in outbound_decision.findings],
                },
            )
            return err, outbound_decision, None

        forwarded_req = outbound_decision.modified_payload or request
        raw_response = transport(forwarded_req)

        inbound_decision = self.inspect_inbound(
            raw_response,
            request_method=method,
            tool_name=tool_name,
            server_name=server_name,
            session=session,
        )
        if inbound_decision.blocked:
            err = make_jsonrpc_error(
                req_id,
                f"Inbound response blocked by MCP Security Proxy: {inbound_decision.reason}",
                code=-32002,
                data={
                    "action": inbound_decision.action.value,
                    "findings": [f.rule_id for f in inbound_decision.findings],
                },
            )
            return err, outbound_decision, inbound_decision

        return raw_response, outbound_decision, inbound_decision
