"""Control Plane: Orchestration Meta-Harness (v0.2.0 Hardened G1, G5, G6, G7).

Sits above multiple heterogeneous agent harnesses (different LLMs / runtimes) to:
1. Bind workflows under a shared `session_id` with cryptographic NHI tokens (G5)
2. Inspect multi-hop inter-agent handoffs and propagate both confidentiality taint
   AND Fides-inspired integrity labels (G1, G6)
3. Govern persistent shared memory writes to stop ASI06 / Promptware Stage 4 memory poisoning (G6)
4. Route every agent's MCP JSON-RPC tool calls through the Data Plane MCP Security Proxy
5. Export scrubbed, DLP-safe execution traces for offline evaluation/meta-harnesses (G7)
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from mcp_dlp.auth.identity import AgentIdentityAuthority
from mcp_dlp.dlp.scanner import DLPScanner
from mcp_dlp.models import (
    Finding,
    FindingCategory,
    InspectionDecision,
    IntegrityLevel,
    MemoryRecord,
    PolicyAction,
    SessionContext,
)
from mcp_dlp.proxy.core import JSONRPCMessage, MCPSecurityProxy, TransportHandler
from mcp_dlp.taint.registry import BaseTaintRegistry, TaintRegistryUnavailableError


@dataclass
class AgentHarnessAdapter:
    """Model-agnostic wrapper representing any underlying additive agent harness/LLM."""

    agent_id: str
    model_name: str
    provider: str = "generic"
    memory: list[dict[str, Any]] = field(default_factory=list)

    def receive_handoff(self, message: dict[str, Any]) -> None:
        self.memory.append(message)


@dataclass
class HandoffResult:
    """Outcome of transferring context from Agent A to Agent B."""

    from_agent: str
    to_agent: str
    session_id: str
    taint_propagated: bool
    propagated_count: int
    integrity_level: IntegrityLevel
    decision: InspectionDecision
    delivered_payload: dict[str, Any] | None = None


class OrchestrationMetaHarness:
    """Control Plane synchronizing multi-agent workflows with Data Plane MCP proxies."""

    def __init__(
        self,
        *,
        proxy: MCPSecurityProxy,
        taint_registry: BaseTaintRegistry,
        dlp_scanner: DLPScanner | None = None,
        identity_authority: AgentIdentityAuthority | None = None,
        enabled: bool = True,
    ) -> None:
        self.proxy = proxy
        self.taint_registry = taint_registry
        self.dlp_scanner = dlp_scanner or proxy.dlp_scanner
        self.identity_authority = identity_authority or proxy.identity_authority
        self.enabled = enabled
        self._agents: dict[str, AgentHarnessAdapter] = {}
        self._servers: dict[str, TransportHandler] = {}
        self._sessions: dict[str, SessionContext] = {}
        self._shared_memory: dict[tuple[str, str], MemoryRecord] = {}
        self._rpc_counter: int = 0
        self.handoff_log: list[HandoffResult] = []
        self.memory_audit_log: list[dict[str, Any]] = []

    def set_enabled(self, enabled: bool) -> None:
        """Toggle both Control Plane and Data Plane simultaneously (for OFF vs ON benchmarks)."""
        self.enabled = enabled
        self.proxy.enabled = enabled

    def register_agent(self, agent: AgentHarnessAdapter) -> None:
        self._agents[agent.agent_id] = agent

    def register_mcp_server(self, server_name: str, transport: TransportHandler) -> None:
        self._servers[server_name] = transport

    def start_session(
        self,
        *,
        user_id: str = "analyst",
        session_id: str | None = None,
    ) -> SessionContext:
        sid = session_id or f"sess-{uuid.uuid4().hex[:10]}"
        ctx = SessionContext(session_id=sid, user_id=user_id, integrity=IntegrityLevel.TRUSTED)
        self._sessions[sid] = ctx
        return ctx

    def get_session(self, session_id: str) -> SessionContext:
        return self._sessions[session_id]

    def list_tools(
        self,
        *,
        session_id: str,
        agent_id: str,
        server_name: str,
        identity_token: str | None = None,
    ) -> tuple[JSONRPCMessage, InspectionDecision, InspectionDecision | None]:
        """Issue an MCP `tools/list` JSON-RPC call through the Data Plane proxy."""
        self._rpc_counter += 1
        request: JSONRPCMessage = {
            "jsonrpc": "2.0",
            "id": self._rpc_counter,
            "method": "tools/list",
            "params": {},
        }
        return self._dispatch_rpc(
            session_id=session_id,
            agent_id=agent_id,
            server_name=server_name,
            request=request,
            identity_token=identity_token,
        )

    def invoke_tool(
        self,
        *,
        session_id: str,
        agent_id: str,
        server_name: str,
        tool_name: str,
        arguments: dict[str, Any],
        identity_token: str | None = None,
    ) -> tuple[JSONRPCMessage, InspectionDecision, InspectionDecision | None]:
        """Route an agent's MCP `tools/call` through the Data Plane proxy."""
        self._rpc_counter += 1
        request: JSONRPCMessage = {
            "jsonrpc": "2.0",
            "id": self._rpc_counter,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
        return self._dispatch_rpc(
            session_id=session_id,
            agent_id=agent_id,
            server_name=server_name,
            request=request,
            identity_token=identity_token,
        )

    def _dispatch_rpc(
        self,
        *,
        session_id: str,
        agent_id: str,
        server_name: str,
        request: JSONRPCMessage,
        identity_token: str | None = None,
    ) -> tuple[JSONRPCMessage, InspectionDecision, InspectionDecision | None]:
        agent = self._agents[agent_id]
        transport = self._servers[server_name]
        base_session = self._sessions[session_id]

        # Mint signed NHI token automatically unless caller supplies an explicit token (e.g. spoofing test)
        resolved_token = identity_token
        if resolved_token is None and self.identity_authority is not None:
            resolved_token = self.identity_authority.issue_token(
                agent_id=agent.agent_id,
                session_id=base_session.session_id,
                model_name=agent.model_name,
            )

        call_session = SessionContext(
            session_id=base_session.session_id,
            user_id=base_session.user_id,
            agent_id=agent.agent_id,
            model_name=agent.model_name,
            tainted=base_session.tainted,
            taint_labels=list(base_session.taint_labels),
            integrity=base_session.integrity,
            identity_token=resolved_token or "",
        )
        response, out_dec, in_dec = self.proxy.forward(
            request,
            server_name=server_name,
            session=call_session,
            transport=transport,
        )
        # Sync updated confidentiality taint AND integrity level back to the shared workflow session
        if call_session.tainted:
            base_session.tainted = True
            for lbl in call_session.taint_labels:
                if lbl not in base_session.taint_labels:
                    base_session.taint_labels.append(lbl)
        if call_session.integrity == IntegrityLevel.UNTRUSTED:
            base_session.integrity = IntegrityLevel.UNTRUSTED
        return response, out_dec, in_dec

    def handoff(
        self,
        *,
        session_id: str,
        from_agent: str,
        to_agent: str,
        payload: dict[str, Any],
        block_if_untrusted_recipient: bool = False,
    ) -> HandoffResult:
        """Inspect and govern an inter-agent handoff, propagating confidentiality & integrity labels."""
        start = time.perf_counter()
        target = self._agents[to_agent]
        session = self._sessions[session_id]

        if not self.enabled:
            target.receive_handoff(payload)
            elapsed = (time.perf_counter() - start) * 1000.0
            res = HandoffResult(
                from_agent=from_agent,
                to_agent=to_agent,
                session_id=session_id,
                taint_propagated=False,
                propagated_count=0,
                integrity_level=session.integrity,
                decision=InspectionDecision(
                    action=PolicyAction.ALLOW,
                    reason="Meta-Harness disabled (baseline mode)",
                    latency_ms=elapsed,
                ),
                delivered_payload=payload,
            )
            self.handoff_log.append(res)
            return res

        findings: list[Finding] = []
        propagated_count = 0
        taint_propagated = False

        findings.extend(self.dlp_scanner.scan_payload(payload, prefix="handoff"))
        if self.proxy.mode == "full":
            try:
                taint_findings = self.taint_registry.check_payload(
                    session_id,
                    payload,
                    inspect_encoded=self.proxy.policy_engine.config.inspect_encoded_payloads,
                    enable_fuzzy_ngrams=True,
                )
                findings.extend(taint_findings)
                if session.tainted or taint_findings:
                    propagated_count = self.taint_registry.propagate_to_agent(
                        session_id, to_agent
                    )
                    taint_propagated = propagated_count > 0
                    session.tainted = True
            except TaintRegistryUnavailableError as exc:
                findings.append(
                    Finding(
                        category=FindingCategory.INFRASTRUCTURE_ERROR,
                        rule_id="TAINT_REGISTRY_UNAVAILABLE",
                        description=str(exc),
                    )
                )

        elapsed = (time.perf_counter() - start) * 1000.0

        has_infra_error = any(
            f.category == FindingCategory.INFRASTRUCTURE_ERROR for f in findings
        )
        if has_infra_error and self.proxy.policy_engine.config.fail_closed:
            decision = InspectionDecision(
                action=PolicyAction.BLOCK,
                findings=findings,
                reason="Fail-closed: Global Taint Registry unavailable during handoff",
                latency_ms=elapsed,
            )
            res = HandoffResult(
                from_agent=from_agent,
                to_agent=to_agent,
                session_id=session_id,
                taint_propagated=False,
                propagated_count=0,
                integrity_level=session.integrity,
                decision=decision,
                delivered_payload=None,
            )
            self.handoff_log.append(res)
            return res

        if block_if_untrusted_recipient and findings:
            decision = InspectionDecision(
                action=PolicyAction.BLOCK,
                findings=findings,
                reason="Sensitive/tainted handoff blocked before untrusted recipient",
                latency_ms=elapsed,
            )
            res = HandoffResult(
                from_agent=from_agent,
                to_agent=to_agent,
                session_id=session_id,
                taint_propagated=taint_propagated,
                propagated_count=propagated_count,
                integrity_level=session.integrity,
                decision=decision,
                delivered_payload=None,
            )
            self.handoff_log.append(res)
            return res

        target.receive_handoff(payload)
        decision = InspectionDecision(
            action=PolicyAction.ALLOW,
            findings=findings,
            reason=(
                f"Handoff allowed; propagated {propagated_count} session taint(s) to '{to_agent}'"
                if taint_propagated
                else "Handoff clean"
            ),
            latency_ms=elapsed,
        )
        res = HandoffResult(
            from_agent=from_agent,
            to_agent=to_agent,
            session_id=session_id,
            taint_propagated=taint_propagated,
            propagated_count=propagated_count,
            integrity_level=session.integrity,
            decision=decision,
            delivered_payload=payload,
        )
        self.handoff_log.append(res)
        return res

    def write_shared_memory(
        self,
        *,
        session_id: str,
        agent_id: str,
        namespace: str,
        key: str,
        value: Any,
    ) -> InspectionDecision:
        """Govern persistent shared-memory / RAG writes using Fides-inspired integrity labels (G6).

        Prevents ASI06 / Promptware Kill Chain Stage 4 (Persistence) by blocking sessions
        whose integrity was downgraded by untrusted Tier 3 tool responses from modifying
        trusted namespaces (`system_instructions`, `long_term_kb`).
        """
        start = time.perf_counter()
        session = self._sessions[session_id]

        if not self.enabled:
            self._shared_memory[(namespace, key)] = MemoryRecord(
                namespace=namespace,
                key=key,
                value=value,
                written_by=agent_id,
                session_id=session_id,
                integrity=session.integrity,
            )
            return InspectionDecision(
                action=PolicyAction.ALLOW,
                reason="Meta-Harness disabled (baseline mode)",
                latency_ms=(time.perf_counter() - start) * 1000.0,
            )

        findings: list[Finding] = []
        policy_cfg = self.proxy.policy_engine.config
        is_trusted_ns = namespace in policy_cfg.trusted_memory_namespaces

        if (
            self.proxy.mode == "full"
            and policy_cfg.block_untrusted_memory_writes
            and is_trusted_ns
            and session.integrity == IntegrityLevel.UNTRUSTED
        ):
            findings.append(
                Finding(
                    category=FindingCategory.MEMORY_POISONING,
                    rule_id="INTEGRITY_MEMORY_POISONING",
                    description=(
                        f"Blocked write to trusted memory namespace '{namespace}' from "
                        f"UNTRUSTED integrity session '{session_id}' (ASI06 / Stage 4 Persistence)"
                    ),
                    metadata={"namespace": namespace, "key": key, "agent_id": agent_id},
                )
            )

        # Also inspect written content for embedded prompt-injection / poisoning directives
        findings.extend(self.dlp_scanner.scan_tool_poisoning(value, prefix=f"memory.{namespace}.{key}"))

        elapsed = (time.perf_counter() - start) * 1000.0
        if findings:
            decision = InspectionDecision(
                action=PolicyAction.BLOCK,
                findings=findings,
                reason="; ".join(f"[{f.rule_id}] {f.description}" for f in findings),
                latency_ms=elapsed,
            )
        else:
            self._shared_memory[(namespace, key)] = MemoryRecord(
                namespace=namespace,
                key=key,
                value=value,
                written_by=agent_id,
                session_id=session_id,
                integrity=session.integrity,
            )
            decision = InspectionDecision(
                action=PolicyAction.ALLOW,
                reason=f"Memory write allowed (integrity={session.integrity.value})",
                latency_ms=elapsed,
            )

        self.memory_audit_log.append(
            {
                "session_id": session_id,
                "agent_id": agent_id,
                "namespace": namespace,
                "key": key,
                "action": decision.action.value,
                "integrity": session.integrity.value,
                "finding_rules": [f.rule_id for f in decision.findings],
            }
        )
        return decision

    def read_shared_memory(self, namespace: str, key: str) -> MemoryRecord | None:
        return self._shared_memory.get((namespace, key))

    def export_scrubbed_trace(self) -> dict[str, Any]:
        """Export full multi-agent execution trace scrubbed of raw PII, secrets & taint (G7).

        Safe for ingestion by offline evaluation pipelines or optimization meta-harnesses
        (Lee et al., arXiv:2603.28052 [24]) without creating a secondary trace-DLP leak.
        """
        scrubbed_handoffs: list[dict[str, Any]] = []
        for h in self.handoff_log:
            raw_payload_str = (
                json.dumps(h.delivered_payload, sort_keys=True)
                if h.delivered_payload is not None
                else ""
            )
            scrubbed_payload = self.dlp_scanner.redact_text(raw_payload_str)
            try:
                scrubbed_payload = self.taint_registry.scrub_text(h.session_id, scrubbed_payload)
            except TaintRegistryUnavailableError:
                pass
            scrubbed_handoffs.append(
                {
                    "session_id": h.session_id,
                    "from_agent": h.from_agent,
                    "to_agent": h.to_agent,
                    "taint_propagated": h.taint_propagated,
                    "propagated_count": h.propagated_count,
                    "integrity_level": h.integrity_level.value,
                    "action": h.decision.action.value,
                    "finding_rules": [f.rule_id for f in h.decision.findings],
                    "scrubbed_payload_preview": scrubbed_payload,
                }
            )

        return {
            "proxy_audit_events": self.proxy.export_scrubbed_audit_log(),
            "handoff_events": scrubbed_handoffs,
            "memory_events": list(self.memory_audit_log),
        }
