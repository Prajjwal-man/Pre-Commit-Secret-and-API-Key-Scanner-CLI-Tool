import json
import os
from pathlib import Path
import sys
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from secretguard import __version__
from secretguard.config import STARTER_CONFIG, ScannerConfig, load_config
from secretguard.gitdiff import GitError, git_root, run_git
from secretguard.models import Finding, ScanResult
from secretguard.patterns import all_rules
from secretguard.scanner import ScanError, install_hook, scan

app = typer.Typer(no_args_is_help=True, help="Offline secret scanning for Git.")
console = Console()
error_console = Console(stderr=True)
FIX_HINT = "Move the value to an environment variable and load it with os.getenv()."


def _load(root: Path) -> ScannerConfig:
    return load_config(root / ".secretguard.toml")


def _print_error(message: str) -> None:
    error_console.print(Text(f"SecretGuard error: {message}", style="red"))


def _render_rich(result: ScanResult) -> None:
    for finding in result.findings:
        title = Text(
            f"{finding.severity}  {finding.path}:{finding.line_number}  {finding.rule}"
        )
        body = Text(f"{finding.masked_snippet}\n\n{FIX_HINT}")
        body.stylize("dim", len(finding.masked_snippet) + 2)
        style = "red" if finding.severity == "CRITICAL" else "yellow"
        console.print(Panel(body, title=title, border_style=style))
    critical = sum(item.severity == "CRITICAL" for item in result.findings)
    warnings = sum(item.severity == "WARNING" for item in result.findings)
    status = "Findings detected" if result.findings else "Clean"
    console.print(Text(
        f"{status}: scanned {result.scanned_files} files in "
        f"{result.duration_seconds:.2f}s | {critical} Critical, {warnings} Warnings"
    ))


def _render_json(result: ScanResult) -> None:
    payload = {
        "scanned_files": result.scanned_files,
        "duration_seconds": round(result.duration_seconds, 4),
        "findings": [
            {
                "path": item.path,
                "line": item.line_number,
                "rule": item.rule,
                "severity": item.severity,
                "snippet": item.masked_snippet,
            }
            for item in result.findings
        ],
    }
    print(json.dumps(payload, ensure_ascii=True))


@app.callback(invoke_without_command=True)
def main(
    version: bool = typer.Option(False, "--version", help="Show the version."),
) -> None:
    if version:
        console.print(__version__)
        raise typer.Exit(0)


@app.command("scan")
def scan_command(
    threshold: float | None = typer.Option(
        None, "--threshold", min=0, max=8, help="Entropy threshold (0-8)."
    ),
    all_files: bool = typer.Option(False, "--all", help="Scan repository files, not only staged lines."),
    path: str | None = typer.Option(None, "--path", help="Scan this working-tree path."),
    output_format: str = typer.Option("rich", "--format", help="Output format: rich or json."),
    warn_only: bool = typer.Option(False, "--warn-only", help="Do not block on findings."),
    interactive: bool = typer.Option(
        False, "--interactive", help="Offer to add an ignore marker to a finding's working-tree line."
    ),
) -> None:
    """Scan staged additions, or the full repository with --all/--path."""
    if output_format not in {"rich", "json"}:
        _print_error("--format must be 'rich' or 'json'.")
        raise typer.Exit(2)
    try:
        root = git_root(Path.cwd())
        config = _load(root)
        result = scan(Path.cwd(), config, threshold, all_files, path)
    except (GitError, ScanError, ValueError) as exc:
        _print_error(str(exc))
        raise typer.Exit(2) from exc
    if output_format == "json":
        _render_json(result)
    else:
        _render_rich(result)
    if interactive and result.findings:
        if not all_files and path is None:
            error_console.print(
                Text(
                    "--interactive edits working-tree files. Use it with --all or --path; "
                    "staged-only scans remain read-only.",
                    style="yellow",
                )
            )
            raise typer.Exit(2)
        try:
            _interactive_ignore(result.findings, root)
        except (OSError, ScanError) as exc:
            _print_error(str(exc))
            raise typer.Exit(2) from exc
    raise typer.Exit(0 if warn_only or not result.findings else 1)


def _interactive_ignore(findings: tuple[Finding, ...], root: Path) -> None:
    seen: set[tuple[str, int]] = set()
    for finding in findings:
        location = (finding.path, finding.line_number)
        if location in seen:
            continue
        seen.add(location)
        choice = typer.prompt(
            f"{finding.path}:{finding.line_number} - add ignore marker to working-tree line? [i/a/skip]",
            default="skip",
            show_default=False,
        ).strip().lower()
        if choice == "a":
            raise typer.Abort()
        if choice != "i":
            continue
        file_path = root / finding.path
        try:
            lines = file_path.read_bytes().decode("utf-8").splitlines(keepends=True)
        except (OSError, UnicodeError) as exc:
            raise ScanError(f"Could not update {finding.path}: {exc}") from exc
        index = finding.line_number - 1
        if index < 0 or index >= len(lines):
            raise ScanError(
                f"{finding.path}:{finding.line_number} is not present in the working tree; "
                "restage the file before retrying"
            )
        if lines[index].endswith("\r\n"):
            ending = "\r\n"
        elif lines[index].endswith(("\n", "\r")):
            ending = lines[index][-1]
        else:
            ending = ""
        content = lines[index][:-len(ending)] if ending else lines[index]
        if "secretguard: ignore" not in content:
            suffix = Path(finding.path).suffix.lower()
            if suffix in {".js", ".jsx", ".ts", ".tsx", ".java", ".c", ".h", ".cpp", ".cs", ".go", ".rs"}:
                marker = "// secretguard: ignore"
            elif suffix in {".py", ".sh", ".bash", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".env"}:
                marker = "# secretguard: ignore"
            else:
                raise ScanError(
                    f"Cannot safely add an inline comment to {finding.path}; "
                    "add the ignore marker manually using that file format's comment syntax"
                )
            lines[index] = content + "  " + marker + ending
            file_path.write_bytes("".join(lines).encode("utf-8"))
        console.print(
            f"Added ignore marker in {finding.path}:{finding.line_number}; "
            "restage the change and run scan again."
        )


@app.command()
def init() -> None:
    """Create starter configuration and install a pre-commit hook."""
    try:
        root = git_root(Path.cwd())
        config_path = root / ".secretguard.toml"
        if config_path.exists():
            raise ScanError(f"Refusing to overwrite existing configuration: {config_path}")
        with config_path.open("x", encoding="utf-8", newline="\n") as config_file:
            config_file.write(STARTER_CONFIG)
        try:
            hook = install_hook(root, sys.executable)
        except (GitError, ScanError, OSError):
            config_path.unlink(missing_ok=True)
            raise
    except (GitError, ScanError, OSError) as exc:
        _print_error(str(exc))
        raise typer.Exit(2) from exc
    console.print(Text(f"Created {config_path} and installed hook at {hook}"))


@app.command()
def doctor() -> None:
    """Check Git, the pre-commit hook, and .env ignore status."""
    checks: list[tuple[str, bool, str]] = []
    try:
        root = git_root(Path.cwd())
        checks.append(("Git repository", True, str(root)))
        hook_raw = run_git(["rev-parse", "--git-path", "hooks/pre-commit"], root)
        hook = Path(hook_raw.decode("utf-8", errors="strict").strip())
        if not hook.is_absolute():
            hook = root / hook
        executable = hook.is_file() and (os.name == "nt" or os.access(hook, os.X_OK))
        checks.append(("Pre-commit hook", executable, str(hook)))
        ignore_path = root / ".gitignore"
        ignored_env = False
        if ignore_path.is_file():
            try:
                content = ignore_path.read_text(encoding="utf-8")
                ignored_env = any(
                    line.strip() in {".env", ".env.*"} for line in content.splitlines()
                )
            except (OSError, UnicodeError):
                ignored_env = False
        checks.append((".env in .gitignore", ignored_env, str(ignore_path)))
    except (GitError, OSError) as exc:
        _print_error(str(exc))
        raise typer.Exit(2) from exc

    table = Table("Check", "Status", "Details")
    for name, ok, detail in checks:
        table.add_row(
            Text(name),
            Text("OK" if ok else "MISSING", style="green" if ok else "red"),
            Text(detail),
        )
    console.print(table)
    raise typer.Exit(0 if all(item[1] for item in checks) else 1)


@app.command()
def rules() -> None:
    """List active built-in and configured detection rules."""
    try:
        root = git_root(Path.cwd())
        config = _load(root)
    except (GitError, ValueError) as exc:
        _print_error(str(exc))
        raise typer.Exit(2) from exc
    table = Table("Rule", "Type")
    table.add_column("Pattern", overflow="fold")
    for rule in all_rules(config.custom_rules):
        table.add_row(
            Text(rule.name),
            "pattern",
            Text(rule.pattern.pattern, overflow="fold"),
        )
    table.add_row(
        Text("High-entropy string"),
        "entropy",
        Text(f"quoted strings with 20+ characters; entropy >= {config.threshold:.2f}"),
    )
    console.print(table)
