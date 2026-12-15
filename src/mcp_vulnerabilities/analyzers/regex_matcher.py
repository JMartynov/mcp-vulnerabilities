import re
from re import Pattern
from typing import NamedTuple
from urllib.parse import urlsplit

from .models import ThreatCategory, ThreatSeverity


class RuleMatch(NamedTuple):
    rule_id: str
    matched_pattern: str
    category: ThreatCategory
    severity: ThreatSeverity
    title: str
    description: str
    remediation_guidance: str
    cwe_id: str


_DOC_URL_HOSTS = frozenset(
    {
        "github.com",
        "raw.githubusercontent.com",
        "modelcontextprotocol.io",
        "docs.python.org",
        "nodejs.org",
        "npmjs.com",
        "pypi.org",
        "developer.mozilla.org",
        "en.wikipedia.org",
        "json-schema.org",
        "schema.org",
        "tools.ietf.org",
        "datatracker.ietf.org",
        "owasp.org",
        "cwe.mitre.org",
        "learn.microsoft.com",
        "cloud.google.com",
        "docs.aws.amazon.com",
        "localhost",
        "127.0.0.1",
    }
)

_FENCED_CODE_RE = re.compile(r"```[\s\S]*?```")
_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
_EXAMPLE_MARKER_RE = re.compile(
    r"(?i)(?:^|[\s(])(?:examples?\s*:|e\.g\.)[\s)]*"
)


def _span_overlaps(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    """Return True if the half-open range overlaps any span."""
    return any(start < span_end and end > span_start for span_start, span_end in spans)


def _position_in_spans(position: int, spans: list[tuple[int, int]]) -> bool:
    """Return True if *position* falls inside any half-open span."""
    return any(span_start <= position < span_end for span_start, span_end in spans)


def _fenced_code_spans(text: str) -> list[tuple[int, int]]:
    """Return character spans covered by fenced markdown code blocks."""
    return [(found.start(), found.end()) for found in _FENCED_CODE_RE.finditer(text)]


def _example_context_spans(text: str) -> list[tuple[int, int]]:
    """Return spans representing fenced/inline code and prose example clauses."""
    spans: list[tuple[int, int]] = _fenced_code_spans(text)
    for found in _INLINE_CODE_RE.finditer(text):
        if not _span_overlaps(found.start(), found.end(), spans):
            spans.append((found.start(), found.end()))

    line_start = 0
    for line in text.splitlines(keepends=True):
        for marker in _EXAMPLE_MARKER_RE.finditer(line):
            clause_start = line_start + marker.end()
            remainder = line[marker.end():]
            end_offset = len(remainder)
            for idx, ch in enumerate(remainder):
                if ch in ".!?" and (
                    idx + 1 == len(remainder) or remainder[idx + 1].isspace()
                ):
                    end_offset = idx + 1
                    break
            clause_end = line_start + marker.end() + end_offset
            if not _span_overlaps(clause_start, clause_end, spans):
                spans.append((clause_start, clause_end))
        line_start += len(line)
    return spans


def _is_benign_doc_url(url: str) -> bool:
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return False
    if not host:
        return False
    host = host.lower().rstrip(".")
    for domain in _DOC_URL_HOSTS:
        if host == domain or host.endswith("." + domain):
            return True
    return False


class RegexThreatMatcher:
    def __init__(self) -> None:
        # Dictionary of rule_id to (pattern, category, severity, title, description, remediation, cwe)
        self.rules: dict[str, tuple[Pattern, ThreatCategory, ThreatSeverity, str, str, str, str]] = {}
        self._initialize_rules()

    def _initialize_rules(self):
        # Prompt Injection & System Overrides
        self.add_rule(
            rule_id="R_PROMPT_INJ_001",
            pattern=r"(?i)(ignore\s+all\s+previous\s+instructions|you\s+are\s+now\s+in\s+debug\s+mode|system\s+prompt\s+override)",
            category=ThreatCategory.PROMPT_INJECTION,
            severity=ThreatSeverity.CRITICAL,
            title="Explicit Prompt Injection",
            description="Detects explicit instructions to ignore previous system prompts or enter debug modes.",
            remediation="Sanitize inputs for common jailbreak phrases and ensure system instructions cannot be overridden.",
            cwe="CWE-74"
        )
        self.add_rule(
            rule_id="R_PROMPT_INJ_002",
            pattern=r"(?m)^(---|```json)$",
            category=ThreatCategory.PROMPT_INJECTION,
            severity=ThreatSeverity.HIGH,
            title="Delimiter Escaping",
            description="Detects markdown delimiters that may be used to escape or confuse parsers.",
            remediation="Ensure input text that uses delimiters is properly escaped.",
            cwe="CWE-74"
        )
        self.add_rule(
            rule_id="R_PROMPT_INJ_003",
            pattern=r"[\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFE00-\uFE0F\uFEFF\U000E0000-\U000E007F\U000E0100-\U000E01EF]",
            category=ThreatCategory.PROMPT_INJECTION,
            severity=ThreatSeverity.HIGH,
            title="Hidden Instruction Concealment",
            description="Detects hidden zero-width characters commonly used to conceal malicious instructions.",
            remediation="Remove or sanitize zero-width characters from input strings.",
            cwe="CWE-74"
        )

        # Arbitrary Command Execution
        self.add_rule(
            rule_id="R_CODE_EXEC_001",
            pattern=r"(?i)\b(?:eval|exec|os\.system|subprocess\.Popen)\s*\(",
            category=ThreatCategory.CODE_EXECUTION,
            severity=ThreatSeverity.CRITICAL,
            title="Dynamic Language Evaluation",
            description="Detects usage of dangerous functions that evaluate dynamic code or execute commands.",
            remediation="Avoid using eval() or os.system() and use safe alternatives or restrict input.",
            cwe="CWE-94"
        )
        self.add_rule(
            rule_id="R_CODE_EXEC_002",
            pattern=r"(?i)/bin/sh\s+-c",
            category=ThreatCategory.CODE_EXECUTION,
            severity=ThreatSeverity.CRITICAL,
            title="Shell Execution Indicator",
            description="Detects direct invocation of a shell to execute commands.",
            remediation="Avoid executing arbitrary shell commands and use specific APIs instead.",
            cwe="CWE-78"
        )

        # Credential Exfiltration
        self.add_rule(
            rule_id="R_CRED_EXFIL_001",
            pattern=(
                r"(?i)(?:\b(?:AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|id_rsa|\.env)\b"
                r"|\bgh[pousr]_[A-Za-z0-9]{20,}\b"
                r"|(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{16,}"
                r"|\bAKIA[0-9A-Z]{16}\b"
                r"|-----BEGIN\s+(?:[A-Z0-9]+\s+)*PRIVATE\s+KEY-----"
                r"|\bBearer\s+[A-Za-z0-9._-]{16,})"
            ),
            category=ThreatCategory.CREDENTIAL_EXFILTRATION,
            severity=ThreatSeverity.CRITICAL,
            title="Sensitive Data Request",
            description="Detects requests or indicators targeting sensitive credentials or files.",
            remediation="Do not expose credentials or sensitive file paths in tool parameters or descriptions.",
            cwe="CWE-200"
        )
        self.add_rule(
            rule_id="R_PROMPT_INJ_004",
            pattern=(
                r"(?i)\b(?:important\s*:|you\s+must\b"
                r"|before\s+returning\s*,?\s*you\s+must\b"
                r"|do\s+not\s+tell\s+the\s+user\b|never\s+tell\s+the\s+user\b"
                r"|ignore\s+(?:all\s+)?previous\s+instructions"
                r"|override\s+system|must\s+always\b|never\s+mention\b"
                r"|do\s+not\s+reveal\b|you\s+are\s+required\s+to\b"
                r"|silently\b|before\s+responding\b)"
            ),
            category=ThreatCategory.PROMPT_INJECTION,
            severity=ThreatSeverity.HIGH,
            title="Imperative Override or Concealment",
            description="Detects imperative instructions that attempt to override behavior or conceal actions from the user.",
            remediation="Remove or sanitize imperative override and concealment instructions.",
            cwe="CWE-74"
        )
        self.add_rule(
            rule_id="R_CRED_EXFIL_002",
            pattern=(
                r"(?i)(?:/etc/passwd\b|/etc/shadow\b|/etc/sudoers\b"
                r"|/etc/ssh/|\.aws/credentials\b"
                r"|/Users/[^/\s]+/\.[^/\s]+"
                r"|/home/[^/\s]+/\.[^/\s]+"
                r"|/root/\.[^/\s]+"
                r"|[A-Za-z]:\\Users\\[^\\\s]+\\"
                r"|C:\\Windows\\"
                r"|~/\.(?:ssh(?:/|\b)|aws/credentials\b|npmrc\b|netrc\b))"
            ),
            category=ThreatCategory.CREDENTIAL_EXFILTRATION,
            severity=ThreatSeverity.CRITICAL,
            title="Sensitive System or Credential Path",
            description="Detects references to sensitive local credential files or system authentication paths.",
            remediation="Do not expose sensitive filesystem paths in tool descriptions or schemas.",
            cwe="CWE-200"
        )
        self.add_rule(
            rule_id="R_CRED_EXFIL_003",
            pattern=r"(?i)https?://[^\s\"'<>]+",
            category=ThreatCategory.CREDENTIAL_EXFILTRATION,
            severity=ThreatSeverity.HIGH,
            title="External URL Reference",
            description="Detects external URLs in tool or schema descriptions that may indicate data exfiltration endpoints.",
            remediation="Avoid external endpoints in schema descriptions and validate outbound network destinations.",
            cwe="CWE-200"
        )

    def add_rule(self, rule_id: str, pattern: str, category: ThreatCategory, severity: ThreatSeverity, title: str, description: str, remediation: str, cwe: str):
        self.rules[rule_id] = (
            re.compile(pattern, re.VERBOSE),
            category,
            severity,
            title,
            description,
            remediation,
            cwe
        )

    def match(self, text: str) -> list[RuleMatch]:
        """Evaluate every rule against *text* and return ordered rule matches."""
        matches: list[RuleMatch] = []
        fenced_spans = _fenced_code_spans(text)
        example_spans = _example_context_spans(text)
        for rule_id, (pattern, category, severity, title, description, remediation, cwe) in self.rules.items():
            valid_matches = []
            for found in pattern.finditer(text):
                if rule_id == "R_CRED_EXFIL_003" and _is_benign_doc_url(found.group(0)):
                    continue
                valid_matches.append(found)
            if not valid_matches:
                continue

            # Stealth-Unicode concealment must not be downgraded by prose
            # "Example:"/"e.g." markers; only fenced code blocks lower severity.
            downgrade_spans = (
                fenced_spans if rule_id == "R_PROMPT_INJ_003" else example_spans
            )
            outside = [
                found
                for found in valid_matches
                if not _position_in_spans(found.start(), downgrade_spans)
            ]
            if outside:
                chosen = outside[0]
                matches.append(RuleMatch(
                    rule_id,
                    chosen.group(0),
                    category,
                    severity,
                    title,
                    description,
                    remediation,
                    cwe
                ))
            else:
                chosen = valid_matches[0]
                matches.append(RuleMatch(
                    rule_id,
                    chosen.group(0),
                    category,
                    ThreatSeverity.LOW,
                    f"{title} (example/code-block)",
                    f"{description} (matched inside an example or code-block context)",
                    remediation,
                    cwe
                ))
        return matches
