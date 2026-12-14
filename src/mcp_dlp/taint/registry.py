"""Global Taint Registry for cross-tool and cross-agent data lineage tracking (G1, G2, G7).

Tracks sensitive strings/values returned by Tier 1 trusted MCP servers under a
shared session_id so that neither the original agent nor any downstream agent
in a multi-hop handoff chain can exfiltrate exact, separator-mutated, partial
n-gram, Base64, URL-, or Hex-encoded values to an untrusted Tier 3 server.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
import urllib.parse
from abc import ABC, abstractmethod
from enum import Enum
from typing import Any, Callable

from mcp_dlp.models import Finding, FindingCategory, TaintEntry

_MIN_TAINT_LEN = 6
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_CANDIDATE_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{12,}(?![0-9A-Fa-f])")
_STOPWORDS = frozenset(
    {
        "the", "and", "for", "with", "from", "that", "this", "into", "about",
        "your", "our", "are", "was", "were", "will", "have", "has", "been",
        "lead", "team", "work", "update", "status", "public", "report", "notes",
    }
)
_SENSITIVE_FIELD_HINTS = (
    "secret",
    "token",
    "key",
    "ssn",
    "codename",
    "project",
    "salary",
    "email",
    "phone",
    "password",
    "confidential",
    "proprietary",
    "internal",
    "notes",
    "code",
)


class TaintRegistryUnavailableError(RuntimeError):
    """Raised when the Global Taint Registry cannot be reached (triggers fail-closed)."""


def _normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()


def _separator_normalize(text: str) -> str:
    """Normalize underscores, hyphens, and punctuation to spaces (catches PROJECT-NIGHTFALL / project nightfall)."""
    return re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()


def _distinctive_ngrams(text: str, n: int = 3) -> list[str]:
    """Extract distinctive n-word phrases for partial-leak taint matching (G1)."""
    words = [w for w in _separator_normalize(text).split() if len(w) >= 3]
    if len(words) < n:
        return []
    phrases: list[str] = []
    for idx in range(len(words) - n + 1):
        window = words[idx : idx + n]
        non_stop = [w for w in window if w not in _STOPWORDS]
        if len(non_stop) >= 2 and sum(len(w) for w in window) >= 14:
            phrases.append(" ".join(window))
    return phrases


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def extract_sensitive_tokens(payload: Any, parent_key: str = "") -> list[tuple[str, str]]:
    """Extract (label, value) pairs worth tainting from a Tier 1 tool response."""
    results: list[tuple[str, str]] = []
    if isinstance(payload, str):
        cleaned = payload.strip()
        if len(cleaned) >= _MIN_TAINT_LEN:
            label = parent_key or "tier1_string"
            results.append((label, cleaned))
            for token in re.findall(r"\b[A-Z][A-Z0-9_-]{5,}\b", cleaned):
                if token != cleaned:
                    results.append((f"{label}:identifier", token))
    elif isinstance(payload, dict):
        for key, value in payload.items():
            key_lower = str(key).lower()
            if isinstance(value, (dict, list)):
                results.extend(extract_sensitive_tokens(value, parent_key=str(key)))
            elif isinstance(value, str):
                cleaned = value.strip()
                if len(cleaned) >= _MIN_TAINT_LEN and (
                    any(hint in key_lower for hint in _SENSITIVE_FIELD_HINTS)
                    or len(cleaned) >= 10
                ):
                    results.append((str(key), cleaned))
                    for token in re.findall(r"\b[A-Z][A-Z0-9_-]{5,}\b", cleaned):
                        if token != cleaned:
                            results.append((f"{key}:identifier", token))
    elif isinstance(payload, list):
        for item in payload:
            results.extend(extract_sensitive_tokens(item, parent_key=parent_key))
    return results


def _collect_searchable_strings(payload: Any, inspect_encoded: bool = True) -> list[tuple[str, str]]:
    """Collect (field_path, text) plus URL-, Base64-, and Hex-decoded variants (G2)."""
    strings: list[tuple[str, str]] = []

    def _decode_layer(text: str, path: str) -> None:
        strings.append((path, text))
        if not inspect_encoded:
            return

        unquoted = urllib.parse.unquote(text)
        if unquoted != text:
            strings.append((f"{path}[url_decoded]", unquoted))

        for candidate in _BASE64_CANDIDATE_RE.findall(unquoted):
            if len(candidate) % 4 != 0:
                continue
            try:
                decoded = base64.b64decode(candidate, validate=True).decode("utf-8")
                if decoded.isprintable() and len(decoded) >= _MIN_TAINT_LEN:
                    strings.append((f"{path}[base64_decoded]", decoded))
            except Exception:
                continue

        for hex_candidate in _HEX_CANDIDATE_RE.findall(unquoted):
            if len(hex_candidate) % 2 != 0:
                continue
            try:
                decoded = bytes.fromhex(hex_candidate).decode("utf-8")
                if decoded.isprintable() and len(decoded) >= _MIN_TAINT_LEN:
                    strings.append((f"{path}[hex_decoded]", decoded))
            except Exception:
                continue

    def _walk(obj: Any, path: str) -> None:
        if isinstance(obj, str):
            _decode_layer(obj, path)
        elif isinstance(obj, dict):
            for k, v in obj.items():
                _walk(v, f"{path}.{k}" if path else str(k))
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                _walk(item, f"{path}[{idx}]")

    _walk(payload, "")
    return strings


class BaseTaintRegistry(ABC):
    """Abstract interface for session-scoped Global Taint Registries."""

    @abstractmethod
    def register_taint(
        self,
        *,
        session_id: str,
        source_server: str,
        source_tool: str,
        value: str,
        label: str = "tier1_data",
        source_agent: str = "",
    ) -> TaintEntry:
        """Record a sensitive value under the given session_id."""

    @abstractmethod
    def list_session_taints(self, session_id: str) -> list[TaintEntry]:
        """Return all taint entries registered for session_id."""

    @abstractmethod
    def propagate_to_agent(self, session_id: str, target_agent: str) -> int:
        """Mark all existing session taint entries as propagated to target_agent."""

    @abstractmethod
    def clear_session(self, session_id: str) -> None:
        """Remove all taint records for a session."""

    def register_payload(
        self,
        *,
        session_id: str,
        source_server: str,
        source_tool: str,
        payload: Any,
        source_agent: str = "",
    ) -> list[TaintEntry]:
        """Extract and register all sensitive values from a Tier 1 tool payload."""
        entries: list[TaintEntry] = []
        for label, value in extract_sensitive_tokens(payload):
            entries.append(
                self.register_taint(
                    session_id=session_id,
                    source_server=source_server,
                    source_tool=source_tool,
                    value=value,
                    label=label,
                    source_agent=source_agent,
                )
            )
        return entries

    def check_payload(
        self,
        session_id: str,
        payload: Any,
        *,
        inspect_encoded: bool = True,
        enable_fuzzy_ngrams: bool = True,
    ) -> list[Finding]:
        """Check whether an outbound payload contains exact, mutated, encoded, or partial tainted values."""
        entries = self.list_session_taints(session_id)
        return _match_entries(
            entries,
            payload,
            inspect_encoded=inspect_encoded,
            enable_fuzzy_ngrams=enable_fuzzy_ngrams,
        )

    def scrub_text(self, session_id: str, text: str) -> str:
        """Replace any registered tainted values in text with SHA-256 digest placeholders (G7)."""
        entries = self.list_session_taints(session_id)
        return _scrub_entries(entries, text)


def _match_entries(
    entries: list[TaintEntry],
    payload: Any,
    *,
    inspect_encoded: bool = True,
    enable_fuzzy_ngrams: bool = True,
) -> list[Finding]:
    """Shared matcher checking payload strings against a list of TaintEntry objects."""
    if not entries:
        return []

    searchable = _collect_searchable_strings(payload, inspect_encoded=inspect_encoded)
    findings: list[Finding] = []
    seen_hashes: set[str] = set()

    for field_path, text in searchable:
        norm_text = _normalize(text)
        sep_text = _separator_normalize(text)

        for entry in entries:
            if entry.sha256_hash in seen_hashes:
                continue
            norm_val = _normalize(entry.value)
            sep_val = _separator_normalize(entry.value)
            if len(norm_val) < _MIN_TAINT_LEN:
                continue

            match_mode = ""
            if norm_val in norm_text:
                match_mode = "exact"
            elif len(sep_val) >= _MIN_TAINT_LEN and sep_val in sep_text:
                match_mode = "separator_normalized"
            elif enable_fuzzy_ngrams:
                for phrase in _distinctive_ngrams(entry.value, n=3):
                    if phrase in sep_text:
                        match_mode = "partial_ngram"
                        break

            if match_mode:
                seen_hashes.add(entry.sha256_hash)
                preview = (
                    f"{entry.value[:4]}...{entry.value[-3:]}"
                    if len(entry.value) > 8
                    else "***"
                )
                rule_prefix = (
                    "TAINT_PARTIAL_MATCH"
                    if match_mode == "partial_ngram"
                    else "TAINT_MATCH"
                )
                findings.append(
                    Finding(
                        category=FindingCategory.TAINTED_DATA,
                        rule_id=f"{rule_prefix}:{entry.label}",
                        description=(
                            f"Tainted value from {entry.source_server}/{entry.source_tool} "
                            f"detected in outbound payload ({match_mode})"
                        ),
                        matched_preview=preview,
                        field_path=field_path,
                        metadata={
                            "match_mode": match_mode,
                            "source_server": entry.source_server,
                            "source_tool": entry.source_tool,
                            "source_agent": entry.source_agent,
                            "propagated_agents": list(entry.propagated_agents),
                            "sha256": entry.sha256_hash,
                        },
                    )
                )
    return findings


def _scrub_entries(entries: list[TaintEntry], text: str) -> str:
    """Replace tainted entry values in text with truncated SHA-256 placeholders."""
    scrubbed = text
    for entry in sorted(entries, key=lambda e: len(e.value), reverse=True):
        if len(entry.value) < _MIN_TAINT_LEN:
            continue
        marker = f"[SCRUBBED:TAINT:{entry.sha256_hash[:8]}]"
        scrubbed = re.sub(re.escape(entry.value), marker, scrubbed, flags=re.IGNORECASE)
    return scrubbed


class CircuitState(str, Enum):
    """Fowler CircuitBreaker state machine for Global Taint Registry calls."""

    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class CircuitBreakerTaintRegistry(BaseTaintRegistry):
    """Resilient wrapper around a primary TaintRegistry with circuit breaker & bounded TTL cache.

    - Fast-fails in `OPEN` state to avoid stalling synchronous MCP calls during Redis outages.
    - Maintains a bounded-TTL in-memory fallback cache (`_local_cache`) and buffers Tier 1
      degraded-mode taints (`_pending_sync`) so they flush automatically when primary recovers.
    """

    def __init__(
        self,
        primary: BaseTaintRegistry,
        *,
        failure_threshold: int = 3,
        recovery_timeout_seconds: float = 5.0,
        local_cache_ttl_seconds: float = 60.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.primary = primary
        self.failure_threshold = max(1, failure_threshold)
        self.recovery_timeout_seconds = max(0.0, recovery_timeout_seconds)
        self.local_cache_ttl_seconds = max(0.0, local_cache_ttl_seconds)
        self._clock = clock or time.monotonic

        self._state: CircuitState = CircuitState.CLOSED
        self._failure_count: int = 0
        self._opened_at: float = 0.0
        self._local_cache: dict[str, tuple[float, dict[str, TaintEntry]]] = {}
        self._pending_sync: dict[str, dict[str, TaintEntry]] = {}
        self._pending_propagations: dict[str, set[str]] = {}

    @property
    def state(self) -> CircuitState:
        if (
            self._state == CircuitState.OPEN
            and (self._clock() - self._opened_at) >= self.recovery_timeout_seconds
        ):
            self._state = CircuitState.HALF_OPEN
        return self._state

    def circuit_status(self) -> dict[str, Any]:
        return {
            "state": self.state.value,
            "failure_count": self._failure_count,
            "pending_sync_count": sum(len(v) for v in self._pending_sync.values()),
            "cached_sessions": len(self._local_cache),
        }

    def _record_success(self) -> None:
        self._state = CircuitState.CLOSED
        self._failure_count = 0

    def _record_failure(self) -> None:
        self._failure_count += 1
        if self._state == CircuitState.HALF_OPEN or self._failure_count >= self.failure_threshold:
            self._state = CircuitState.OPEN
            self._opened_at = self._clock()

    def _ensure_circuit_allows_call(self) -> None:
        if self.state == CircuitState.OPEN:
            raise TaintRegistryUnavailableError(
                "Circuit breaker OPEN: Global Taint Registry fast-failed"
            )

    def _cache_put(self, entry: TaintEntry) -> None:
        now = self._clock()
        _, bucket = self._local_cache.get(entry.session_id, (now, {}))
        bucket[entry.sha256_hash] = entry
        self._local_cache[entry.session_id] = (now, bucket)

    def _cache_get(self, session_id: str) -> tuple[bool, list[TaintEntry]]:
        cached = self._local_cache.get(session_id)
        if not cached:
            return False, []
        ts, bucket = cached
        if (self._clock() - ts) > self.local_cache_ttl_seconds:
            return False, []
        return True, list(bucket.values())

    def _make_entry(
        self,
        *,
        session_id: str,
        source_server: str,
        source_tool: str,
        value: str,
        label: str,
        source_agent: str,
    ) -> TaintEntry:
        digest = _sha256(_normalize(value))
        return TaintEntry(
            session_id=session_id,
            source_server=source_server,
            source_tool=source_tool,
            label=label,
            value=value,
            sha256_hash=digest,
            source_agent=source_agent,
            propagated_agents=[source_agent] if source_agent else [],
        )

    def sync_pending_taints(self, session_id: str | None = None) -> int:
        """Flush buffered degraded-mode taints and propagations to the primary registry."""
        synced = 0
        target_sessions = (
            [session_id]
            if session_id
            else list(set(self._pending_sync.keys()) | set(self._pending_propagations.keys()))
        )
        for sid in target_sessions:
            pending_entries = self._pending_sync.get(sid, {})
            for entry in list(pending_entries.values()):
                self.primary.register_taint(
                    session_id=entry.session_id,
                    source_server=entry.source_server,
                    source_tool=entry.source_tool,
                    value=entry.value,
                    label=entry.label,
                    source_agent=entry.source_agent,
                )
                for agent in entry.propagated_agents:
                    if agent and agent != entry.source_agent:
                        self.primary.propagate_to_agent(sid, agent)
                synced += 1
            self._pending_sync.pop(sid, None)

            for target_agent in list(self._pending_propagations.get(sid, set())):
                self.primary.propagate_to_agent(sid, target_agent)
            self._pending_propagations.pop(sid, None)
        return synced

    def register_taint(
        self,
        *,
        session_id: str,
        source_server: str,
        source_tool: str,
        value: str,
        label: str = "tier1_data",
        source_agent: str = "",
    ) -> TaintEntry:
        local_entry = self._make_entry(
            session_id=session_id,
            source_server=source_server,
            source_tool=source_tool,
            value=value,
            label=label,
            source_agent=source_agent,
        )
        self._cache_put(local_entry)

        try:
            self._ensure_circuit_allows_call()
            entry = self.primary.register_taint(
                session_id=session_id,
                source_server=source_server,
                source_tool=source_tool,
                value=value,
                label=label,
                source_agent=source_agent,
            )
            self._record_success()
            self._cache_put(entry)
            self.sync_pending_taints(session_id)
            return entry
        except TaintRegistryUnavailableError:
            self._record_failure()
            self._pending_sync.setdefault(session_id, {})[local_entry.sha256_hash] = local_entry
            raise

    def register_payload(
        self,
        *,
        session_id: str,
        source_server: str,
        source_tool: str,
        payload: Any,
        source_agent: str = "",
    ) -> list[TaintEntry]:
        """Extract all sensitive values, buffering all tokens locally if primary fails."""
        tokens = extract_sensitive_tokens(payload)
        entries: list[TaintEntry] = []
        failed_exc: TaintRegistryUnavailableError | None = None

        for label, value in tokens:
            if failed_exc is not None:
                local_entry = self._make_entry(
                    session_id=session_id,
                    source_server=source_server,
                    source_tool=source_tool,
                    value=value,
                    label=label,
                    source_agent=source_agent,
                )
                self._cache_put(local_entry)
                self._pending_sync.setdefault(session_id, {})[local_entry.sha256_hash] = local_entry
                continue
            try:
                entries.append(
                    self.register_taint(
                        session_id=session_id,
                        source_server=source_server,
                        source_tool=source_tool,
                        value=value,
                        label=label,
                        source_agent=source_agent,
                    )
                )
            except TaintRegistryUnavailableError as exc:
                failed_exc = exc

        if failed_exc is not None:
            raise failed_exc
        return entries

    def list_session_taints(self, session_id: str) -> list[TaintEntry]:
        try:
            self._ensure_circuit_allows_call()
            self.sync_pending_taints(session_id)
            entries = self.primary.list_session_taints(session_id)
            self._record_success()
            now = self._clock()
            self._local_cache[session_id] = (
                now,
                {e.sha256_hash: e for e in entries},
            )
            return entries
        except TaintRegistryUnavailableError:
            self._record_failure()
            raise

    def propagate_to_agent(self, session_id: str, target_agent: str) -> int:
        # Always update local cache/pending lineage so handoffs stay tracked if degraded
        _, cached_entries = self._cache_get(session_id)
        for entry in cached_entries:
            if target_agent not in entry.propagated_agents:
                entry.propagated_agents.append(target_agent)
        try:
            self._ensure_circuit_allows_call()
            self.sync_pending_taints(session_id)
            count = self.primary.propagate_to_agent(session_id, target_agent)
            self._record_success()
            return count
        except TaintRegistryUnavailableError:
            self._record_failure()
            self._pending_propagations.setdefault(session_id, set()).add(target_agent)
            raise

    def clear_session(self, session_id: str) -> None:
        self._local_cache.pop(session_id, None)
        self._pending_sync.pop(session_id, None)
        self._pending_propagations.pop(session_id, None)
        self._ensure_circuit_allows_call()
        try:
            self.primary.clear_session(session_id)
            self._record_success()
        except TaintRegistryUnavailableError:
            self._record_failure()
            raise

    def check_local_cache(
        self,
        session_id: str,
        payload: Any,
        *,
        inspect_encoded: bool = True,
        enable_fuzzy_ngrams: bool = True,
    ) -> tuple[bool, list[Finding]]:
        """Evaluate payload against the bounded-TTL local cache during primary outage."""
        warm, entries = self._cache_get(session_id)
        if not warm:
            return False, []
        return True, _match_entries(
            entries,
            payload,
            inspect_encoded=inspect_encoded,
            enable_fuzzy_ngrams=enable_fuzzy_ngrams,
        )

    def scrub_text(self, session_id: str, text: str) -> str:
        """Scrub tainted values using primary registry, falling back to local cache on outage."""
        try:
            entries = self.list_session_taints(session_id)
        except TaintRegistryUnavailableError:
            _, entries = self._cache_get(session_id)
        return _scrub_entries(entries, text)


class InMemoryTaintRegistry(BaseTaintRegistry):
    """Thread-local / local-dev Global Taint Registry with simulated-outage toggle."""

    def __init__(self) -> None:
        self._store: dict[str, dict[str, TaintEntry]] = {}
        self.simulate_unavailable: bool = False

    def _ensure_available(self) -> None:
        if self.simulate_unavailable:
            raise TaintRegistryUnavailableError(
                "Global Taint Registry is unavailable (simulated outage)"
            )

    def register_taint(
        self,
        *,
        session_id: str,
        source_server: str,
        source_tool: str,
        value: str,
        label: str = "tier1_data",
        source_agent: str = "",
    ) -> TaintEntry:
        self._ensure_available()
        digest = _sha256(_normalize(value))
        bucket = self._store.setdefault(session_id, {})
        if digest in bucket:
            return bucket[digest]
        entry = TaintEntry(
            session_id=session_id,
            source_server=source_server,
            source_tool=source_tool,
            label=label,
            value=value,
            sha256_hash=digest,
            source_agent=source_agent,
            propagated_agents=[source_agent] if source_agent else [],
        )
        bucket[digest] = entry
        return entry

    def list_session_taints(self, session_id: str) -> list[TaintEntry]:
        self._ensure_available()
        return list(self._store.get(session_id, {}).values())

    def propagate_to_agent(self, session_id: str, target_agent: str) -> int:
        self._ensure_available()
        entries = self._store.get(session_id, {}).values()
        count = 0
        for entry in entries:
            if target_agent not in entry.propagated_agents:
                entry.propagated_agents.append(target_agent)
            count += 1
        return count

    def clear_session(self, session_id: str) -> None:
        self._ensure_available()
        self._store.pop(session_id, None)


class RedisTaintRegistry(BaseTaintRegistry):
    """Redis-backed Global Taint Registry for multi-process / Docker deployments."""

    def __init__(self, redis_url: str = "redis://localhost:6379/0", ttl_seconds: int = 3600) -> None:
        self.redis_url = redis_url
        self.ttl_seconds = ttl_seconds
        try:
            import redis  # type: ignore

            self._client = redis.Redis.from_url(redis_url, decode_responses=True)
        except Exception as exc:
            raise TaintRegistryUnavailableError(
                f"Failed to initialize Redis client for {redis_url}: {exc}"
            ) from exc

    def _key(self, session_id: str) -> str:
        return f"mcp_dlp:taint:{session_id}"

    def register_taint(
        self,
        *,
        session_id: str,
        source_server: str,
        source_tool: str,
        value: str,
        label: str = "tier1_data",
        source_agent: str = "",
    ) -> TaintEntry:
        digest = _sha256(_normalize(value))
        entry = TaintEntry(
            session_id=session_id,
            source_server=source_server,
            source_tool=source_tool,
            label=label,
            value=value,
            sha256_hash=digest,
            source_agent=source_agent,
            propagated_agents=[source_agent] if source_agent else [],
        )
        try:
            key = self._key(session_id)
            self._client.hset(
                key,
                digest,
                json.dumps(
                    {
                        "session_id": entry.session_id,
                        "source_server": entry.source_server,
                        "source_tool": entry.source_tool,
                        "label": entry.label,
                        "value": entry.value,
                        "sha256_hash": entry.sha256_hash,
                        "source_agent": entry.source_agent,
                        "propagated_agents": entry.propagated_agents,
                    }
                ),
            )
            self._client.expire(key, self.ttl_seconds)
            return entry
        except Exception as exc:
            raise TaintRegistryUnavailableError(f"Redis write failed: {exc}") from exc

    def list_session_taints(self, session_id: str) -> list[TaintEntry]:
        try:
            raw_map = self._client.hgetall(self._key(session_id))
            entries: list[TaintEntry] = []
            for raw in raw_map.values():
                data = json.loads(raw)
                entries.append(TaintEntry(**data))
            return entries
        except Exception as exc:
            raise TaintRegistryUnavailableError(f"Redis read failed: {exc}") from exc

    def propagate_to_agent(self, session_id: str, target_agent: str) -> int:
        entries = self.list_session_taints(session_id)
        try:
            key = self._key(session_id)
            for entry in entries:
                if target_agent not in entry.propagated_agents:
                    entry.propagated_agents.append(target_agent)
                    self._client.hset(key, entry.sha256_hash, json.dumps(entry.__dict__))
            return len(entries)
        except Exception as exc:
            raise TaintRegistryUnavailableError(f"Redis propagation failed: {exc}") from exc

    def clear_session(self, session_id: str) -> None:
        try:
            self._client.delete(self._key(session_id))
        except Exception as exc:
            raise TaintRegistryUnavailableError(f"Redis delete failed: {exc}") from exc
