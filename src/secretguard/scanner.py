from fnmatch import fnmatch
from pathlib import Path
import time

from secretguard.config import DEFAULT_IGNORED_PATHS, ScannerConfig
from secretguard.gitdiff import (
    GitError,
    git_root,
    run_git,
    staged_added_lines,
    staged_paths,
)
from secretguard.models import AddedLine, Finding, Rule, ScanResult
from secretguard.patterns import all_rules, redact_spans, shannon_entropy
from secretguard.patterns import QUOTED_STRING_RE

IGNORE_MARKER = "secretguard: ignore"


class ScanError(RuntimeError):
    pass


def is_blocked_path(path: str) -> bool:
    name = Path(path).name.lower()
    if name in {".env.example", ".env.template"}:
        return False
    if name == ".env" or name.startswith(".env."):
        return True
    if name.endswith((".pem", ".key")) or name == "id_rsa":
        return True
    return False


def is_ignored_path(path: str, configured: tuple[str, ...]) -> bool:
    patterns = (*DEFAULT_IGNORED_PATHS, *configured)
    return any(fnmatch(path, pattern) or fnmatch(Path(path).name, pattern) for pattern in patterns)


def _detect(line: AddedLine, threshold: float, rules: tuple[Rule, ...]) -> list[Finding]:
    if IGNORE_MARKER in line.text:
        return []
    findings: list[Finding] = []
    matches: list[tuple[int, int, str, str]] = []
    for rule in rules:
        for match in rule.pattern.finditer(line.text):
            start, end = match.span(rule.group)
            if end > start:
                matches.append((start, end, rule.name, "CRITICAL"))
    if matches:
        redacted_line = redact_spans(
            line.text, [(start, end) for start, end, _, _ in matches]
        )
        for start, end, name, severity in matches:
            findings.append(
                Finding(
                    line.path, line.line_number, name, severity,
                    redacted_line,
                )
            )
        return findings

    entropy_matches: list[tuple[int, int]] = []
    for match in QUOTED_STRING_RE.finditer(line.text):
        candidate = match.group(1)
        if shannon_entropy(candidate) >= threshold:
            entropy_matches.append(match.span(1))
    redacted_line = redact_spans(line.text, entropy_matches)
    for start, end in entropy_matches:
        findings.append(
            Finding(
                line.path,
                line.line_number,
                "High-entropy string",
                "WARNING",
                redacted_line,
            )
        )
    return findings


def _full_scan_files(root: Path, selected_path: str | None) -> list[str]:
    output = run_git(["ls-files", "-co", "--exclude-standard", "-z"], root)
    paths = [
        item.decode("utf-8", errors="surrogateescape")
        for item in output.split(b"\0")
        if item
    ]
    if selected_path is not None:
        normalized = selected_path.replace("\\", "/").rstrip("/")
        if normalized in {"", "."}:
            normalized = "."
        elif Path(normalized).is_absolute() or ".." in Path(normalized).parts:
            raise ScanError("--path must be a relative path inside the Git repository")
        if normalized != "." and not (root / normalized).exists():
            raise ScanError(f"Path does not exist: {selected_path}")
        if normalized != ".":
            paths = [
                path for path in paths
                if path == normalized or path.startswith(normalized + "/")
            ]
    return paths


def _read_full_lines(root: Path, path: str) -> list[AddedLine]:
    file_path = root / path
    if file_path.is_symlink():
        return []
    try:
        contents = file_path.read_bytes()
    except OSError as exc:
        raise ScanError(f"Could not read {path}: {exc}") from exc
    if b"\0" in contents:
        return []
    try:
        text = contents.decode("utf-8")
    except UnicodeDecodeError:
        return []
    return [AddedLine(path, number, line) for number, line in enumerate(text.splitlines(), 1)]


def scan(
    start: Path,
    config: ScannerConfig,
    threshold: float | None = None,
    all_files: bool = False,
    selected_path: str | None = None,
) -> ScanResult:
    started = time.perf_counter()
    try:
        root = git_root(start)
        if all_files or selected_path is not None:
            paths = _full_scan_files(root, selected_path)
            added_lines = []
            normalized_selection = (
                selected_path.replace("\\", "/").rstrip("/")
                if selected_path is not None
                else None
            )
            staged_sensitive = [
                path
                for path in staged_paths(root)
                if is_blocked_path(path)
                and (
                    normalized_selection in {None, "", "."}
                    or path == normalized_selection
                    or path.startswith(normalized_selection + "/")
                )
            ]
            blocked = sorted(
                {path for path in paths if is_blocked_path(path)} | set(staged_sensitive)
            )
            scan_paths = [
                path for path in paths
                if not is_blocked_path(path) and not is_ignored_path(path, config.ignored_paths)
            ]
            for path in scan_paths:
                added_lines.extend(_read_full_lines(root, path))
            scanned_count = len(scan_paths) + len(blocked)
        else:
            paths = staged_paths(root)
            blocked = [path for path in paths if is_blocked_path(path)]
            scan_paths = [
                path for path in paths
                if not is_blocked_path(path) and not is_ignored_path(path, config.ignored_paths)
            ]
            added_lines = staged_added_lines(root, scan_paths)
            scanned_count = len(scan_paths) + len(blocked)
    except (GitError, OSError, ValueError) as exc:
        if isinstance(exc, ScanError):
            raise
        raise ScanError(str(exc)) from exc

    findings = [
        Finding(path, 1, "Blocked sensitive filename", "CRITICAL", "[file blocked]")
        for path in blocked
    ]
    rules = all_rules(config.custom_rules)
    active_threshold = config.threshold if threshold is None else threshold
    if not 0 <= active_threshold <= 8:
        raise ScanError("Threshold must be between 0 and 8")
    for line in added_lines:
        findings.extend(_detect(line, active_threshold, rules))

    duration = time.perf_counter() - started
    return ScanResult(scanned_count, tuple(findings), duration)


def install_hook(root: Path, python_executable: str) -> Path:
    git_path = run_git(["rev-parse", "--git-path", "hooks/pre-commit"], root)
    hook_path = Path(git_path.decode("utf-8", errors="strict").strip())
    if not hook_path.is_absolute():
        hook_path = root / hook_path
    hook_path.parent.mkdir(parents=True, exist_ok=True)
    if hook_path.exists() or hook_path.is_symlink():
        raise ScanError(f"Refusing to overwrite existing hook: {hook_path}")
    executable = python_executable.replace("\\", "/")
    quoted = "'" + executable.replace("'", "'\\''") + "'"
    hook_text = (
        "#!/bin/sh\n"
        f"exec {quoted} -m secretguard scan\n"
    )
    try:
        hook_path.write_text(hook_text, encoding="utf-8", newline="\n")
        hook_path.chmod(0o755)
    except OSError as exc:
        hook_path.unlink(missing_ok=True)
        raise ScanError(f"Could not make hook executable: {exc}") from exc
    return hook_path
