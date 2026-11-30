from pathlib import Path

from secretguard.gitdiff import staged_added_lines


def test_staged_diff_extracts_only_added_lines(tmp_path: Path) -> None:
    import subprocess

    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True)
    file_path = tmp_path / "sample.txt"
    file_path.write_text("before\n", encoding="utf-8")
    subprocess.run(["git", "add", "sample.txt"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=tmp_path, check=True, capture_output=True)
    file_path.write_text("before\nadded one\nadded two\n", encoding="utf-8")
    subprocess.run(["git", "add", "sample.txt"], cwd=tmp_path, check=True)

    assert [(item.path, item.line_number, item.text) for item in staged_added_lines(tmp_path)] == [
        ("sample.txt", 2, "added one"),
        ("sample.txt", 3, "added two"),
    ]
