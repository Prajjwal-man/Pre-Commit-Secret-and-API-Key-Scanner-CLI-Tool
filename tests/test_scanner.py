from pathlib import Path
import subprocess
import json

from secretguard.config import ScannerConfig
from secretguard.cli import _interactive_ignore, app
from secretguard.models import Finding
from secretguard.scanner import is_blocked_path, is_ignored_path, scan
from typer.testing import CliRunner


def test_sensitive_filenames_and_safe_env_templates() -> None:
    assert is_blocked_path(".env")
    assert is_blocked_path("config/.env.production")
    assert is_blocked_path("keys/server.pem")
    assert is_blocked_path("id_rsa")
    assert not is_blocked_path(".env.example")
    assert not is_blocked_path(".env.template")


def test_default_and_configured_skip_patterns() -> None:
    assert is_ignored_path("package-lock.json", ())
    assert is_ignored_path("assets/app.min.js", ())
    assert is_ignored_path("vendor/generated.txt", ("vendor/**",))
    assert not is_ignored_path("src/main.py", ())


def test_config_defaults() -> None:
    assert ScannerConfig().threshold == 4.2


def test_staged_scan_reports_redacted_additions_only(tmp_path: Path) -> None:
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.invalid"], cwd=tmp_path, check=True
    )
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True)
    source = tmp_path / "app.py"
    source.write_text("value = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "commit", "-m", "initial"], cwd=tmp_path, check=True, capture_output=True
    )

    fake = "AKIA" + "1" * 16
    source.write_text(f'value = "{fake}"\n', encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True)
    source.write_text(f'value = "{fake}"\nunstaged = "not scanned"\n', encoding="utf-8")

    result = scan(tmp_path, ScannerConfig())

    assert len(result.findings) == 1
    assert result.findings[0].line_number == 1
    assert fake not in result.findings[0].masked_snippet


def test_scan_command_json_and_warn_only_exit_codes(tmp_path: Path, monkeypatch) -> None:
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.invalid"], cwd=tmp_path, check=True
    )
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True)
    source = tmp_path / "app.py"
    source.write_text("pass\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "commit", "-m", "initial"], cwd=tmp_path, check=True, capture_output=True
    )
    fake = "AKIA" + "1" * 16
    source.write_text(f'value = "{fake}"\n', encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True)
    monkeypatch.chdir(tmp_path)

    runner = CliRunner()
    blocked = runner.invoke(app, ["scan", "--format", "json"])
    warning = runner.invoke(app, ["scan", "--format", "json", "--warn-only"])
    path_scan = runner.invoke(app, ["scan", "--path", ".", "--format", "json"])

    assert blocked.exit_code == 1
    assert warning.exit_code == 0
    assert path_scan.exit_code == 1
    assert fake not in blocked.stdout
    assert fake not in path_scan.stdout
    assert "AKIA...1111" in blocked.stdout
    assert json.loads(blocked.stdout)["findings"][0]["severity"] == "CRITICAL"


def test_init_installs_lf_hook_and_config(tmp_path: Path, monkeypatch) -> None:
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(app, ["init"])

    hook = tmp_path / ".git" / "hooks" / "pre-commit"
    assert result.exit_code == 0
    assert (tmp_path / ".secretguard.toml").is_file()
    assert hook.read_bytes().startswith(b"#!/bin/sh\n")
    assert b"\r\n" not in hook.read_bytes()


def test_version_option() -> None:
    result = CliRunner().invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "0.1.0" in result.stdout


def test_interactive_ignore_preserves_crlf(tmp_path: Path, monkeypatch) -> None:
    source = tmp_path / "example.py"
    source.write_bytes(b"value = 1\r\n")
    monkeypatch.setattr("secretguard.cli.typer.prompt", lambda *args, **kwargs: "i")

    _interactive_ignore(
        (Finding("example.py", 1, "test rule", "WARNING", "[redacted]"),),
        tmp_path,
    )

    assert source.read_bytes() == b"value = 1  # secretguard: ignore\r\n"


def test_staged_private_file_is_blocked_without_scanning_content(tmp_path: Path) -> None:
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.invalid"], cwd=tmp_path, check=True
    )
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True)
    placeholder = tmp_path / "tracked.txt"
    placeholder.write_text("safe\n", encoding="utf-8")
    subprocess.run(["git", "add", "tracked.txt"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "commit", "-m", "initial"], cwd=tmp_path, check=True, capture_output=True
    )

    private_file = tmp_path / ".env"
    fake = "private-" + "value-" * 8
    private_file.write_text(f"TOKEN={fake}\n", encoding="utf-8")
    subprocess.run(["git", "add", "-f", ".env"], cwd=tmp_path, check=True)

    result = scan(tmp_path, ScannerConfig())

    assert len(result.findings) == 1
    assert result.findings[0].rule == "Blocked sensitive filename"
    assert fake not in result.findings[0].masked_snippet
