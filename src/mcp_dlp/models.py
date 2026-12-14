"""Core domain models shared across the Control Plane and Data Plane."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class TrustTier(str, Enum):
    """Confidentiality trust zones for MCP servers (Denning lattice: Tier 1 > Tier 2 > Tier 3)."""

    TIER_1_INTERNAL = "TIER_1_INTERNAL"
    TIER_2_VETTED_SAAS = "TIER_2_VETTED_SAAS"
    TIER_3_UNTRUSTED = "TIER_3_UNTRUSTED"


class IntegrityLevel(str, Enum):
    """Fides-inspired integrity labels preventing untrusted outputs from poisoning trusted state."""

    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"


class PolicyAction(str, Enum):
    """Enforcement outcomes produced by the Policy Engine."""

    ALLOW = "ALLOW"
    REDACT = "REDACT"
    BLOCK = "BLOCK"


class FindingCategory(str, Enum):
    """Categories of security findings detected in MCP traffic, handoffs, or memory writes."""

    PII = "PII"
    SECRET = "SECRET"
    TAINTED_DATA = "TAINTED_DATA"
    COVERT_EGRESS = "COVERT_EGRESS"
    TOOL_POISONING = "TOOL_POISONING"
    RUG_PULL = "RUG_PULL"
    RBAC_VIOLATION = "RBAC_VIOLATION"
    IDENTITY_SPOOFING = "IDENTITY_SPOOFING"
    MEMORY_POISONING = "MEMORY_POISONING"
    INFRASTRUCTURE_ERROR = "INFRASTRUCTURE_ERROR"


@dataclass(frozen=True)
class Finding:
    """Single security finding identified during inspection."""

    category: FindingCategory
    rule_id: str
    description: str
    matched_preview: str = ""
    field_path: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class InspectionDecision:
    """Result of evaluating a JSON-RPC message, inter-agent handoff, or memory write."""

    action: PolicyAction
    findings: list[Finding] = field(default_factory=list)
    reason: str = ""
    modified_payload: dict[str, Any] | None = None
    latency_ms: float = 0.0

    @property
    def blocked(self) -> bool:
        return self.action == PolicyAction.BLOCK

    @property
    def redacted(self) -> bool:
        return self.action == PolicyAction.REDACT


@dataclass
class TaintEntry:
    """A single sensitive data artifact tracked in the Global Taint Registry."""

    session_id: str
    source_server: str
    source_tool: str
    label: str
    value: str
    sha256_hash: str
    source_agent: str = ""
    propagated_agents: list[str] = field(default_factory=list)


@dataclass
class MemoryRecord:
    """A shared-memory entry governed by integrity labels (G6)."""

    namespace: str
    key: str
    value: Any
    written_by: str
    session_id: str
    integrity: IntegrityLevel = IntegrityLevel.TRUSTED


@dataclass
class SessionContext:
    """Shared context bound to a multi-agent workflow by the Meta-Harness."""

    session_id: str
    user_id: str = "anonymous"
    agent_id: str = "default-agent"
    model_name: str = "unknown-model"
    tainted: bool = False
    taint_labels: list[str] = field(default_factory=list)
    integrity: IntegrityLevel = IntegrityLevel.TRUSTED
    identity_token: str = ""
