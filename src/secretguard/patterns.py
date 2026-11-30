from collections import Counter
import math
import re

from secretguard.config import CustomRule
from secretguard.models import Rule

BUILTIN_RULES = (
    Rule("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    Rule(
        "GitHub token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    Rule("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    Rule("Stripe secret key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    Rule(
        "Generic secret assignment",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|secret|token|password|passwd)\b\s*[:=]\s*["'](?P<secret>[^"'\s]{8,})["']"""
        ),
        "secret",
    ),
)

QUOTED_STRING_RE = re.compile(r"""["']([^"'\\]{20,})["']""")


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


def all_rules(custom_rules: tuple[CustomRule, ...] = ()) -> tuple[Rule, ...]:
    return BUILTIN_RULES + tuple(
        Rule(rule.name, rule.pattern) for rule in custom_rules
    )


def mask_secret(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}...{value[-4:]}"


def redact_spans(line: str, spans: list[tuple[int, int]]) -> str:
    merged: list[tuple[int, int]] = []
    for start, end in sorted((start, end) for start, end in spans if end > start):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    redacted = line
    for start, end in reversed(merged):
        redacted = redacted[:start] + mask_secret(line[start:end]) + redacted[end:]
    return redacted
