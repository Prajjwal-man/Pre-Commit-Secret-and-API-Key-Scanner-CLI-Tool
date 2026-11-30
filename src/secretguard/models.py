from dataclasses import dataclass
import re


@dataclass(frozen=True)
class AddedLine:
    path: str
    line_number: int
    text: str


@dataclass(frozen=True)
class Finding:
    path: str
    line_number: int
    rule: str
    severity: str
    masked_snippet: str


@dataclass(frozen=True)
class ScanResult:
    scanned_files: int
    findings: tuple[Finding, ...]
    duration_seconds: float


@dataclass(frozen=True)
class Rule:
    name: str
    pattern: re.Pattern[str]
    group: int | str = 0
