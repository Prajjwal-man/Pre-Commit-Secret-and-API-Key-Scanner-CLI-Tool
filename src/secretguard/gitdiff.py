import re
import subprocess
from pathlib import Path

from secretguard.models import AddedLine

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


class GitError(RuntimeError):
    pass


def run_git(args: list[str], cwd: Path) -> bytes:
    try:
        completed = subprocess.run(
            ["git", *args],
            cwd=cwd,
            check=False,
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except OSError as exc:
        raise GitError(f"Could not run Git: {exc}") from exc
    if completed.returncode:
        message = completed.stderr.decode("utf-8", errors="replace").strip()
        raise GitError(message or "Git command failed")
    return completed.stdout


def git_root(start: Path) -> Path:
    output = run_git(["rev-parse", "--show-toplevel"], start)
    return Path(output.decode("utf-8", errors="strict").strip())


def staged_paths(root: Path) -> list[str]:
    output = run_git(
        ["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"], root
    )
    return [part.decode("utf-8", errors="surrogateescape") for part in output.split(b"\0") if part]


def staged_added_lines(root: Path, paths: list[str] | None = None) -> list[AddedLine]:
    args = [
        "-c", "core.quotePath=false", "diff", "--cached", "--no-color",
        "--no-ext-diff", "-U0",
    ]
    if paths is not None:
        if not paths:
            return []
        args.extend(["--", *(f":(literal){path}" for path in paths)])
    else:
        args.append("--")
    output = run_git(args, root)
    text = output.decode("utf-8", errors="replace")
    added: list[AddedLine] = []
    current_path: str | None = None
    line_number: int | None = None

    for line in text.splitlines():
        if line.startswith("+++ "):
            marker = line[4:]
            current_path = marker[2:] if marker.startswith("b/") else None
            line_number = None
            continue
        hunk = _HUNK_RE.match(line)
        if hunk:
            line_number = int(hunk.group(1))
            continue
        if line.startswith("diff ") or line.startswith("--- "):
            continue
        if line.startswith("+") and current_path is not None and line_number is not None:
            added.append(AddedLine(current_path, line_number, line[1:]))
            line_number += 1
        elif line.startswith(" ") and line_number is not None:
            line_number += 1
    return added
