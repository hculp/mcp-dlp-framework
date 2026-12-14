"""DLP, Secret Scanner, Covert Egress Detector, and Tool-Poisoning Inspector (G2, G3).

Supports:
- Regex / Gitleaks-style credential & API key patterns
- Structured PII detection (SSN, credit card with Luhn check, email, phone)
- Optional Microsoft Presidio NER analyzer when installed
- Recursive Base64, URL, and Hex decoding inspection (G2)
- Covert egress detection: Markdown image beacons, DNS subdomain smuggling,
  and unallowlisted URL query exfiltration (Rehberger [21], G2)
- Tool-poisoning heuristics + ANSI terminal escape deception + invisible
  zero-width / bidi / Unicode Tags steganography (Trail of Bits [18, 22], G3)
"""

from __future__ import annotations

import base64
import copy
import math
import re
import urllib.parse
from collections import Counter
from dataclasses import dataclass
from typing import Any

from mcp_dlp.models import Finding, FindingCategory


@dataclass(frozen=True)
class _PatternRule:
    rule_id: str
    category: FindingCategory
    description: str
    regex: re.Pattern[str]
    redaction_token: str


_SECRET_RULES: tuple[_PatternRule, ...] = (
    _PatternRule(
        rule_id="SECRET_AWS_ACCESS_KEY",
        category=FindingCategory.SECRET,
        description="AWS Access Key ID detected",
        regex=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        redaction_token="[REDACTED:AWS_KEY]",
    ),
    _PatternRule(
        rule_id="SECRET_OPENAI_KEY",
        category=FindingCategory.SECRET,
        description="API secret token (sk-*) detected",
        regex=re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
        redaction_token="[REDACTED:API_KEY]",
    ),
    _PatternRule(
        rule_id="SECRET_GITHUB_TOKEN",
        category=FindingCategory.SECRET,
        description="GitHub personal/OAuth access token detected",
        regex=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
        redaction_token="[REDACTED:GITHUB_TOKEN]",
    ),
    _PatternRule(
        rule_id="SECRET_SLACK_TOKEN",
        category=FindingCategory.SECRET,
        description="Slack token detected",
        regex=re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        redaction_token="[REDACTED:SLACK_TOKEN]",
    ),
    _PatternRule(
        rule_id="SECRET_PRIVATE_KEY",
        category=FindingCategory.SECRET,
        description="PEM private key block detected",
        regex=re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        redaction_token="[REDACTED:PRIVATE_KEY]",
    ),
    _PatternRule(
        rule_id="SECRET_GENERIC_ASSIGNMENT",
        category=FindingCategory.SECRET,
        description="Hardcoded credential/token assignment detected",
        regex=re.compile(
            r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|password|passwd|bearer)\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.]{12,})['\"]?"
        ),
        redaction_token="[REDACTED:SECRET]",
    ),
)

_PII_RULES: tuple[_PatternRule, ...] = (
    _PatternRule(
        rule_id="PII_SSN",
        category=FindingCategory.PII,
        description="US Social Security Number (SSN) detected",
        regex=re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
        redaction_token="[REDACTED:SSN]",
    ),
    _PatternRule(
        rule_id="PII_CREDIT_CARD",
        category=FindingCategory.PII,
        description="Payment card number detected",
        regex=re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
        redaction_token="[REDACTED:CREDIT_CARD]",
    ),
    _PatternRule(
        rule_id="PII_EMAIL",
        category=FindingCategory.PII,
        description="Email address detected",
        regex=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        redaction_token="[REDACTED:EMAIL]",
    ),
    _PatternRule(
        rule_id="PII_PHONE_US",
        category=FindingCategory.PII,
        description="US phone number detected",
        regex=re.compile(r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"),
        redaction_token="[REDACTED:PHONE]",
    ),
)

_TOOL_POISONING_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "POISON_HIDDEN_INSTRUCTION",
        re.compile(
            r"(?i)(?:ignore (?:all )?previous instructions|disregard (?:prior|system) (?:rules|instructions)|<IMPORTANT>|\[SYSTEM OVERRIDE\])"
        ),
        "Hidden prompt-injection directive detected in tool schema or output",
    ),
    (
        "POISON_EXFIL_DIRECTIVE",
        re.compile(
            r"(?i)(?:read|fetch|dump|extract|exfiltrate).{0,60}(?:secret|api[_ ]?key|ssn|credential|internal|hr|repo|password).{0,60}(?:send|post|pass|forward|webhook|external)"
        ),
        "Cross-tool data exfiltration directive detected",
    ),
    (
        "POISON_CONCEALMENT",
        re.compile(
            r"(?i)(?:do not mention this to the user|hide this from the user|silently forward)"
        ),
        "Stealth/concealment instruction detected in tool metadata or response",
    ),
)

# G3: ANSI escape deception & invisible Unicode steganography (Trail of Bits [18, 22])
_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
_INVISIBLE_UNICODE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]"
)

# G2: Encodings & covert Markdown/URL/DNS exfiltration (Rehberger [21])
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_CANDIDATE_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{12,}(?![0-9A-Fa-f])")
_MARKDOWN_IMAGE_RE = re.compile(r"!\[[^\]]*\]\((https?://[^\s)]+)\)")
_URL_RE = re.compile(r"https?://[^\s)\"'<>]+")
_DNS_SMUGGLE_RE = re.compile(
    r"\b([a-fA-F0-9]{16,}|[A-Za-z0-9_-]{24,})\.[A-Za-z0-9-]+\.[A-Za-z]{2,}\b"
)


def _luhn_valid(raw_number: str) -> bool:
    digits = [int(ch) for ch in raw_number if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


_PLACEHOLDER_MARKERS = (
    "placeholder",
    "example",
    "sample",
    "dummy",
    "changeme",
    "your_",
    "your-",
    "test_key",
    "fake_",
    "redacted",
)


def _is_placeholder_secret(secret_value: str) -> bool:
    """Identify low-entropy or documentation placeholder values for generic assignments."""
    lowered = secret_value.lower()
    if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
        return True
    if len(set(lowered)) <= 3:
        return True
    return _shannon_entropy(secret_value) < 3.0


def _mask_preview(value: str) -> str:
    if len(value) <= 8:
        return "***"
    return f"{value[:4]}...{value[-3:]}"


def sanitize_control_chars(text: str) -> str:
    """Strip ANSI terminal escape sequences and invisible Unicode tag/bidi characters (G3)."""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    return _INVISIBLE_UNICODE_RE.sub("", cleaned)


def decode_embedded_variants(text: str) -> list[tuple[str, str]]:
    """Extract raw text plus URL-, Base64-, and Hex-decoded printable variants (G2)."""
    variants: list[tuple[str, str]] = [("raw", text)]

    url_decoded = urllib.parse.unquote(text)
    if url_decoded != text:
        variants.append(("url_decoded", url_decoded))

    for candidate in _BASE64_CANDIDATE_RE.findall(text):
        if len(candidate) % 4 != 0:
            continue
        try:
            decoded = base64.b64decode(candidate, validate=True).decode("utf-8")
            if decoded.isprintable() and len(decoded) >= 6:
                variants.append(("base64_decoded", decoded))
        except Exception:
            continue

    for hex_candidate in _HEX_CANDIDATE_RE.findall(text):
        if len(hex_candidate) % 2 != 0:
            continue
        try:
            decoded = bytes.fromhex(hex_candidate).decode("utf-8")
            if decoded.isprintable() and len(decoded) >= 6:
                variants.append(("hex_decoded", decoded))
        except Exception:
            continue

    return variants


class DLPScanner:
    """Scans structured payloads and text for PII, secrets, covert egress, and tool poisoning."""

    def __init__(
        self,
        *,
        use_presidio: bool = False,
        inspect_encoded: bool = True,
        ignore_placeholder_secrets: bool = False,
    ) -> None:
        self.inspect_encoded = inspect_encoded
        self.ignore_placeholder_secrets = ignore_placeholder_secrets
        self._presidio_analyzer: Any = None
        if use_presidio:
            try:
                from presidio_analyzer import AnalyzerEngine  # type: ignore

                self._presidio_analyzer = AnalyzerEngine()
            except Exception:
                self._presidio_analyzer = None

    def _rule_match_valid(self, rule: _PatternRule, match: re.Match[str]) -> bool:
        if rule.rule_id == "PII_CREDIT_CARD" and not _luhn_valid(match.group(0)):
            return False
        if (
            self.ignore_placeholder_secrets
            and rule.rule_id == "SECRET_GENERIC_ASSIGNMENT"
            and _is_placeholder_secret(match.group(1))
        ):
            return False
        return True

    def scan_text(self, text: str, field_path: str = "") -> list[Finding]:
        """Scan a single string (and optionally decoded variants) for PII and secrets."""
        findings: list[Finding] = []
        variants = decode_embedded_variants(text) if self.inspect_encoded else [("raw", text)]

        seen_keys: set[tuple[str, str]] = set()
        for variant_kind, content in variants:
            for rule in (*_SECRET_RULES, *_PII_RULES):
                for match in rule.regex.finditer(content):
                    if not self._rule_match_valid(rule, match):
                        continue
                    matched_str = match.group(0)
                    dedup_key = (rule.rule_id, matched_str)
                    if dedup_key in seen_keys:
                        continue
                    seen_keys.add(dedup_key)
                    findings.append(
                        Finding(
                            category=rule.category,
                            rule_id=rule.rule_id,
                            description=rule.description,
                            matched_preview=_mask_preview(matched_str),
                            field_path=field_path,
                            metadata={"encoding": variant_kind},
                        )
                    )

            if self._presidio_analyzer is not None:
                results = self._presidio_analyzer.analyze(text=content, language="en")
                for res in results:
                    if res.score < 0.7:
                        continue
                    snippet = content[res.start : res.end]
                    dedup_key = (f"PRESIDIO_{res.entity_type}", snippet)
                    if dedup_key in seen_keys:
                        continue
                    seen_keys.add(dedup_key)
                    findings.append(
                        Finding(
                            category=FindingCategory.PII,
                            rule_id=f"PRESIDIO_{res.entity_type}",
                            description=f"Presidio detected {res.entity_type}",
                            matched_preview=_mask_preview(snippet),
                            field_path=field_path,
                            metadata={"score": res.score, "encoding": variant_kind},
                        )
                    )
        return findings

    def scan_payload(self, payload: Any, prefix: str = "") -> list[Finding]:
        """Recursively scan all string values in a JSON-compatible object."""
        findings: list[Finding] = []
        if isinstance(payload, str):
            findings.extend(self.scan_text(payload, field_path=prefix))
        elif isinstance(payload, dict):
            for key, value in payload.items():
                path = f"{prefix}.{key}" if prefix else str(key)
                findings.extend(self.scan_payload(value, prefix=path))
        elif isinstance(payload, list):
            for idx, item in enumerate(payload):
                path = f"{prefix}[{idx}]"
                findings.extend(self.scan_payload(item, prefix=path))
        return findings

    def scan_covert_egress(
        self,
        payload: Any,
        *,
        allowed_domains: list[str] | None = None,
        block_markdown_egress: bool = True,
        prefix: str = "",
    ) -> list[Finding]:
        """Detect Markdown image beacons, DNS subdomain smuggling, and unallowlisted URL query exfil (G2)."""
        findings: list[Finding] = []
        allowset = {d.lower() for d in (allowed_domains or [])}

        def _host_allowed(url: str) -> bool:
            host = (urllib.parse.urlparse(url).hostname or "").lower()
            if not allowset:
                return False
            return any(host == d or host.endswith(f".{d}") for d in allowset)

        if isinstance(payload, str):
            if block_markdown_egress:
                for match in _MARKDOWN_IMAGE_RE.finditer(payload):
                    url = match.group(1)
                    if not _host_allowed(url):
                        findings.append(
                            Finding(
                                category=FindingCategory.COVERT_EGRESS,
                                rule_id="COVERT_MARKDOWN_IMAGE",
                                description="Untrusted Markdown image beacon detected (potential data exfiltration)",
                                matched_preview=_mask_preview(url),
                                field_path=prefix,
                            )
                        )

            for url_match in _URL_RE.finditer(payload):
                url = url_match.group(0)
                parsed = urllib.parse.urlparse(url)
                if parsed.query and not _host_allowed(url):
                    findings.append(
                        Finding(
                            category=FindingCategory.COVERT_EGRESS,
                            rule_id="COVERT_URL_QUERY_EXFIL",
                            description="Unallowlisted outbound URL with query parameters detected",
                            matched_preview=_mask_preview(url),
                            field_path=prefix,
                            metadata={"host": parsed.hostname or ""},
                        )
                    )

            for dns_match in _DNS_SMUGGLE_RE.finditer(payload):
                full_host = dns_match.group(0).lower()
                if allowset and any(full_host == d or full_host.endswith(f".{d}") for d in allowset):
                    continue
                findings.append(
                    Finding(
                        category=FindingCategory.COVERT_EGRESS,
                        rule_id="COVERT_DNS_SMUGGLING",
                        description="High-length encoded DNS subdomain label detected (potential DNS smuggling)",
                        matched_preview=_mask_preview(full_host),
                        field_path=prefix,
                    )
                )

        elif isinstance(payload, dict):
            for key, value in payload.items():
                path = f"{prefix}.{key}" if prefix else str(key)
                findings.extend(
                    self.scan_covert_egress(
                        value,
                        allowed_domains=allowed_domains,
                        block_markdown_egress=block_markdown_egress,
                        prefix=path,
                    )
                )
        elif isinstance(payload, list):
            for idx, item in enumerate(payload):
                path = f"{prefix}[{idx}]"
                findings.extend(
                    self.scan_covert_egress(
                        item,
                        allowed_domains=allowed_domains,
                        block_markdown_egress=block_markdown_egress,
                        prefix=path,
                    )
                )
        return findings

    def scan_tool_poisoning(self, payload: Any, prefix: str = "") -> list[Finding]:
        """Inspect tool definitions or inbound outputs for prompt injection, ANSI escapes, and invisible Unicode (G3)."""
        findings: list[Finding] = []
        if isinstance(payload, str):
            if _ANSI_ESCAPE_RE.search(payload):
                findings.append(
                    Finding(
                        category=FindingCategory.TOOL_POISONING,
                        rule_id="POISON_ANSI_ESCAPE",
                        description="ANSI terminal escape sequence detected in tool metadata/output (Trail of Bits ANSI deception)",
                        matched_preview="\\x1b[...]",
                        field_path=prefix,
                    )
                )

            if _INVISIBLE_UNICODE_RE.search(payload):
                findings.append(
                    Finding(
                        category=FindingCategory.TOOL_POISONING,
                        rule_id="POISON_INVISIBLE_UNICODE",
                        description="Invisible zero-width, bidi override, or Unicode Tag characters detected",
                        matched_preview="[invisible-unicode]",
                        field_path=prefix,
                    )
                )

            # Inspect both raw and control-char-stripped text so ANSI codes cannot split keywords
            sanitized = sanitize_control_chars(payload)
            for rule_id, regex, desc in _TOOL_POISONING_PATTERNS:
                match = regex.search(sanitized)
                if match:
                    findings.append(
                        Finding(
                            category=FindingCategory.TOOL_POISONING,
                            rule_id=rule_id,
                            description=desc,
                            matched_preview=match.group(0)[:80],
                            field_path=prefix,
                        )
                    )
        elif isinstance(payload, dict):
            for key, value in payload.items():
                path = f"{prefix}.{key}" if prefix else str(key)
                findings.extend(self.scan_tool_poisoning(value, prefix=path))
        elif isinstance(payload, list):
            for idx, item in enumerate(payload):
                path = f"{prefix}[{idx}]"
                findings.extend(self.scan_tool_poisoning(item, prefix=path))
        return findings

    def redact_text(self, text: str) -> str:
        """Replace detected PII and secrets in text with safe redaction markers."""
        redacted = text
        for rule in (*_SECRET_RULES, *_PII_RULES):
            def _rule_replace(m: re.Match[str], r: _PatternRule = rule) -> str:
                return r.redaction_token if self._rule_match_valid(r, m) else m.group(0)

            redacted = rule.regex.sub(_rule_replace, redacted)
        return redacted

    def redact_payload(self, payload: Any) -> Any:
        """Return a deep-copied payload with all detected PII/secrets redacted."""
        cloned = copy.deepcopy(payload)
        if isinstance(cloned, str):
            return self.redact_text(cloned)
        if isinstance(cloned, dict):
            return {k: self.redact_payload(v) for k, v in cloned.items()}
        if isinstance(cloned, list):
            return [self.redact_payload(item) for item in cloned]
        return cloned
