from secretguard.patterns import BUILTIN_RULES, mask_secret, shannon_entropy
from secretguard.models import AddedLine
from secretguard.scanner import _detect


def test_known_key_is_detected_and_redacted() -> None:
    fake = "AKIA" + "1" * 16
    findings = _detect(AddedLine("app.py", 4, f'key = "{fake}"'), 4.2, BUILTIN_RULES)

    assert findings
    assert findings[0].severity == "CRITICAL"
    assert fake not in findings[0].masked_snippet
    assert findings[0].masked_snippet.endswith("...1111\"")


def test_all_pattern_matches_on_a_line_are_redacted() -> None:
    aws_fake = "AKIA" + "1" * 16
    other_fake = "short-" + "secret-" + "value"
    line = AddedLine("app.py", 1, f'aws = "{aws_fake}"; token = "{other_fake}"')

    findings = _detect(line, 4.2, BUILTIN_RULES)

    assert len(findings) == 2
    assert all(aws_fake not in item.masked_snippet for item in findings)
    assert all(other_fake not in item.masked_snippet for item in findings)


def test_entropy_detection_and_regex_deduplication() -> None:
    noisy = "aB3$xY9!kL2@" + "pQ7#zM4^"
    entropy = _detect(AddedLine("app.py", 1, f'value = "{noisy}"'), 4.2, BUILTIN_RULES)
    assignment = "api" + '_key = "short-secret-value"'
    regex_hit = _detect(AddedLine("app.py", 2, assignment), 0, BUILTIN_RULES)

    assert entropy and entropy[0].rule == "High-entropy string"
    assert noisy not in entropy[0].masked_snippet
    assert len(regex_hit) == 1
    assert regex_hit[0].rule == "Generic secret assignment"


def test_mask_entropy_and_ignore_marker() -> None:
    assert mask_secret("abcdefghijk") == "abcd...hijk"
    assert shannon_entropy("aaaa") == 0
    assert _detect(AddedLine("test.py", 1, 'token = "secret-value" # secretguard: ignore'), 0, BUILTIN_RULES) == []
