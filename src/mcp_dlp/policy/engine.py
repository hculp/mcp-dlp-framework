"""Trust-zone Policy Engine with YAML loading, RBAC, schema pinning, and tier-partitioned availability."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp_dlp.models import (
    Finding,
    FindingCategory,
    InspectionDecision,
    PolicyAction,
    TrustTier,
)

_ACTION_SEVERITY = {
    PolicyAction.ALLOW: 0,
    PolicyAction.REDACT: 1,
    PolicyAction.BLOCK: 2,
}


@dataclass(frozen=True)
class ServerPolicy:
    name: str
    tier: TrustTier
    taint_outputs: bool = False
    description: str = ""


@dataclass(frozen=True)
class TierRule:
    on_pii: PolicyAction = PolicyAction.BLOCK
    on_secret: PolicyAction = PolicyAction.BLOCK
    on_tainted_data: PolicyAction = PolicyAction.BLOCK
    on_covert_egress: PolicyAction = PolicyAction.BLOCK
    on_tool_poisoning: PolicyAction = PolicyAction.BLOCK
    on_infrastructure_error: PolicyAction = PolicyAction.BLOCK


@dataclass(frozen=True)
class CircuitBreakerConfig:
    failure_threshold: int = 3
    recovery_timeout_seconds: float = 5.0
    local_cache_ttl_seconds: float = 60.0


@dataclass
class PolicyConfig:
    fail_closed: bool = True
    tier_partitioned_availability: bool = True
    allow_cached_tier2_reads: bool = True
    inspect_encoded_payloads: bool = True
    pin_tool_schemas: bool = True
    require_signed_identity: bool = False
    block_markdown_egress: bool = True
    block_untrusted_memory_writes: bool = True
    ignore_placeholder_secrets: bool = False
    taint_exempt_tools: list[str] = field(default_factory=list)
    circuit_breaker: CircuitBreakerConfig = field(default_factory=CircuitBreakerConfig)
    read_only_tool_prefixes: list[str] = field(
        default_factory=lambda: ["get_", "read_", "list_", "search_", "fetch_"]
    )
    allowed_egress_domains: list[str] = field(default_factory=list)
    trusted_memory_namespaces: list[str] = field(
        default_factory=lambda: ["system_instructions", "long_term_kb"]
    )
    servers: dict[str, ServerPolicy] = field(default_factory=dict)
    tier_rules: dict[TrustTier, TierRule] = field(default_factory=dict)
    agent_rbac: dict[str, list[TrustTier]] = field(default_factory=dict)


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Minimal indentation-aware YAML loader fallback when PyYAML is not installed."""
    root: dict[str, Any] = {}
    stack: list[tuple[int, Any]] = [(-1, root)]

    lines = [
        line.rstrip()
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]

    for idx, raw_line in enumerate(lines):
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()

        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()

        container = stack[-1][1]

        if stripped.startswith("- "):
            item_val = _coerce_scalar(stripped[2:].strip())
            if isinstance(container, list):
                container.append(item_val)
            continue

        key, _, raw_val = stripped.partition(":")
        key = key.strip()
        raw_val = raw_val.strip()

        if raw_val == "":
            next_is_list = False
            if idx + 1 < len(lines):
                next_line = lines[idx + 1]
                next_indent = len(next_line) - len(next_line.lstrip(" "))
                if next_indent > indent and next_line.strip().startswith("- "):
                    next_is_list = True
            new_container: Any = [] if next_is_list else {}
            container[key] = new_container
            stack.append((indent, new_container))
        else:
            container[key] = _coerce_scalar(raw_val)

    return root


def _coerce_scalar(val: str) -> Any:
    if val.lower() == "true":
        return True
    if val.lower() == "false":
        return False
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    return val


def _load_yaml_dict(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text)
        return loaded if isinstance(loaded, dict) else {}
    except ImportError:
        return _parse_simple_yaml(text)


class PolicyEngine:
    """Evaluates trust-zone, RBAC, schema-pinning, NHI, egress, and tier-partitioned failure rules."""

    def __init__(self, config: PolicyConfig) -> None:
        self.config = config
        self._pinned_schemas: dict[tuple[str, str], str] = {}

    @classmethod
    def from_yaml(cls, path: str | Path) -> PolicyEngine:
        raw = _load_yaml_dict(Path(path))
        servers: dict[str, ServerPolicy] = {}
        for name, spec in raw.get("servers", {}).items():
            servers[name] = ServerPolicy(
                name=name,
                tier=TrustTier(spec["tier"]),
                taint_outputs=bool(spec.get("taint_outputs", False)),
                description=str(spec.get("description", "")),
            )

        tier_rules: dict[TrustTier, TierRule] = {}
        for tier_name, spec in raw.get("tier_rules", {}).items():
            tier_rules[TrustTier(tier_name)] = TierRule(
                on_pii=PolicyAction(spec.get("on_pii", "BLOCK")),
                on_secret=PolicyAction(spec.get("on_secret", "BLOCK")),
                on_tainted_data=PolicyAction(spec.get("on_tainted_data", "BLOCK")),
                on_covert_egress=PolicyAction(spec.get("on_covert_egress", "BLOCK")),
                on_tool_poisoning=PolicyAction(spec.get("on_tool_poisoning", "BLOCK")),
                on_infrastructure_error=PolicyAction(
                    spec.get("on_infrastructure_error", "BLOCK")
                ),
            )

        agent_rbac: dict[str, list[TrustTier]] = {}
        for agent_id, spec in raw.get("agent_rbac", {}).items():
            allowed = spec.get("allowed_tiers", []) if isinstance(spec, dict) else spec
            agent_rbac[agent_id] = [TrustTier(t) for t in allowed]

        cb_raw = raw.get("circuit_breaker", {})
        cb_cfg = CircuitBreakerConfig(
            failure_threshold=int(cb_raw.get("failure_threshold", 3)),
            recovery_timeout_seconds=float(cb_raw.get("recovery_timeout_seconds", 5.0)),
            local_cache_ttl_seconds=float(cb_raw.get("local_cache_ttl_seconds", 60.0)),
        )

        return cls(
            PolicyConfig(
                fail_closed=bool(raw.get("fail_closed", True)),
                tier_partitioned_availability=bool(
                    raw.get("tier_partitioned_availability", True)
                ),
                allow_cached_tier2_reads=bool(raw.get("allow_cached_tier2_reads", True)),
                inspect_encoded_payloads=bool(raw.get("inspect_encoded_payloads", True)),
                pin_tool_schemas=bool(raw.get("pin_tool_schemas", True)),
                require_signed_identity=bool(raw.get("require_signed_identity", False)),
                block_markdown_egress=bool(raw.get("block_markdown_egress", True)),
                block_untrusted_memory_writes=bool(
                    raw.get("block_untrusted_memory_writes", True)
                ),
                ignore_placeholder_secrets=bool(
                    raw.get("ignore_placeholder_secrets", False)
                ),
                taint_exempt_tools=list(raw.get("taint_exempt_tools", [])),
                circuit_breaker=cb_cfg,
                read_only_tool_prefixes=list(
                    raw.get(
                        "read_only_tool_prefixes",
                        ["get_", "read_", "list_", "search_", "fetch_"],
                    )
                ),
                allowed_egress_domains=list(raw.get("allowed_egress_domains", [])),
                trusted_memory_namespaces=list(
                    raw.get("trusted_memory_namespaces", ["system_instructions", "long_term_kb"])
                ),
                servers=servers,
                tier_rules=tier_rules,
                agent_rbac=agent_rbac,
            )
        )

    def get_server_policy(self, server_name: str) -> ServerPolicy:
        """Unknown servers default to TIER_3_UNTRUSTED (fail-safe least privilege)."""
        if server_name in self.config.servers:
            return self.config.servers[server_name]
        return ServerPolicy(
            name=server_name,
            tier=TrustTier.TIER_3_UNTRUSTED,
            taint_outputs=False,
            description="Unregistered server (default untrusted)",
        )

    def is_read_only_tool(self, method: str, tool_name: str) -> bool:
        """Identify read-only MCP calls eligible for Tier 2 bounded local cache fallback."""
        if method == "tools/list":
            return True
        lowered = tool_name.lower()
        return any(lowered.startswith(prefix.lower()) for prefix in self.config.read_only_tool_prefixes)

    def check_agent_rbac(self, agent_id: str, server_name: str) -> Finding | None:
        """Verify agent_id is authorized to invoke tools on the target server's trust tier."""
        if not agent_id or agent_id not in self.config.agent_rbac:
            return None
        server_policy = self.get_server_policy(server_name)
        allowed = self.config.agent_rbac[agent_id]
        if server_policy.tier not in allowed:
            return Finding(
                category=FindingCategory.RBAC_VIOLATION,
                rule_id="RBAC_TIER_DENIED",
                description=(
                    f"Agent '{agent_id}' is not permitted to access "
                    f"{server_policy.tier.value} server '{server_name}'"
                ),
                metadata={
                    "agent_id": agent_id,
                    "server": server_name,
                    "tier": server_policy.tier.value,
                },
            )
        return None

    def verify_tool_schema_pin(
        self, server_name: str, tool_definition: dict[str, Any]
    ) -> Finding | None:
        """Detect rug-pull schema mutations after initial tool approval (ETDI / TOFU)."""
        if not self.config.pin_tool_schemas:
            return None
        tool_name = str(tool_definition.get("name", "unknown"))
        canonical = json.dumps(tool_definition, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        key = (server_name, tool_name)
        previous = self._pinned_schemas.get(key)
        if previous is None:
            self._pinned_schemas[key] = digest
            return None
        if previous != digest:
            return Finding(
                category=FindingCategory.RUG_PULL,
                rule_id="SCHEMA_RUG_PULL",
                description=(
                    f"Tool schema mutation (rug pull) detected for '{server_name}/{tool_name}'"
                ),
                metadata={"previous_sha256": previous, "current_sha256": digest},
            )
        return None

    def evaluate(self, server_name: str, findings: list[Finding]) -> InspectionDecision:
        """Map findings against the destination server's trust-tier rules."""
        if not findings:
            return InspectionDecision(action=PolicyAction.ALLOW, findings=[], reason="Clean payload")

        server_policy = self.get_server_policy(server_name)
        tier_rule = self.config.tier_rules.get(server_policy.tier, TierRule())

        chosen = PolicyAction.ALLOW
        reasons: list[str] = []

        for finding in findings:
            if finding.category == FindingCategory.PII:
                candidate = tier_rule.on_pii
            elif finding.category == FindingCategory.SECRET:
                candidate = tier_rule.on_secret
            elif finding.category == FindingCategory.TAINTED_DATA:
                candidate = tier_rule.on_tainted_data
            elif finding.category == FindingCategory.COVERT_EGRESS:
                candidate = tier_rule.on_covert_egress
            elif finding.category in (
                FindingCategory.TOOL_POISONING,
                FindingCategory.RUG_PULL,
                FindingCategory.RBAC_VIOLATION,
                FindingCategory.IDENTITY_SPOOFING,
                FindingCategory.MEMORY_POISONING,
            ):
                candidate = PolicyAction.BLOCK
            elif finding.category == FindingCategory.INFRASTRUCTURE_ERROR:
                if not self.config.fail_closed:
                    candidate = PolicyAction.ALLOW
                elif self.config.tier_partitioned_availability:
                    candidate = tier_rule.on_infrastructure_error
                else:
                    candidate = PolicyAction.BLOCK
            else:
                candidate = PolicyAction.BLOCK

            if _ACTION_SEVERITY[candidate] > _ACTION_SEVERITY[chosen]:
                chosen = candidate
            if candidate != PolicyAction.ALLOW:
                reasons.append(f"[{finding.rule_id}] {finding.description}")

        reason_summary = "; ".join(reasons) if reasons else "Allowed by trust-tier policy"
        return InspectionDecision(action=chosen, findings=findings, reason=reason_summary)
