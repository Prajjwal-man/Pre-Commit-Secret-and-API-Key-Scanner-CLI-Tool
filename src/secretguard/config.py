from dataclasses import dataclass
from pathlib import Path
import re
import tomllib

DEFAULT_THRESHOLD = 4.2
DEFAULT_IGNORED_PATHS = [
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "Pipfile.lock",
    "*.min.js",
]

STARTER_CONFIG = """threshold = 4.2
ignored_paths = []

[[custom_rules]]
name = "Company token"
pattern = 'ACME_[A-Za-z0-9]{24}'
"""


@dataclass(frozen=True)
class CustomRule:
    name: str
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class ScannerConfig:
    threshold: float = DEFAULT_THRESHOLD
    ignored_paths: tuple[str, ...] = ()
    custom_rules: tuple[CustomRule, ...] = ()


def load_config(path: Path) -> ScannerConfig:
    if not path.exists():
        return ScannerConfig()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"Could not read configuration: {exc}") from exc

    threshold = data.get("threshold", DEFAULT_THRESHOLD)
    if not isinstance(threshold, (int, float)) or isinstance(threshold, bool):
        raise ValueError("Configuration 'threshold' must be a number")
    if not 0 <= threshold <= 8:
        raise ValueError("Configuration 'threshold' must be between 0 and 8")

    ignored_paths = data.get("ignored_paths", [])
    if not isinstance(ignored_paths, list) or not all(
        isinstance(item, str) for item in ignored_paths
    ):
        raise ValueError("Configuration 'ignored_paths' must be an array of strings")

    custom_data = data.get("custom_rules", [])
    if not isinstance(custom_data, list):
        raise ValueError("Configuration 'custom_rules' must be an array of tables")
    custom_rules: list[CustomRule] = []
    for index, item in enumerate(custom_data):
        if not isinstance(item, dict):
            raise ValueError(f"Configuration custom_rules[{index}] must be a table")
        name, pattern = item.get("name"), item.get("pattern")
        if not isinstance(name, str) or not name.strip() or not isinstance(pattern, str):
            raise ValueError(
                f"Configuration custom_rules[{index}] needs a name and pattern"
            )
        try:
            compiled = re.compile(pattern)
        except re.error as exc:
            raise ValueError(
                f"Invalid regex in custom_rules[{index}]: {exc}"
            ) from exc
        custom_rules.append(CustomRule(name, compiled))

    unknown = set(data) - {"threshold", "ignored_paths", "custom_rules"}
    if unknown:
        raise ValueError(f"Unknown configuration option(s): {', '.join(sorted(unknown))}")
    return ScannerConfig(
        threshold=float(threshold),
        ignored_paths=tuple(ignored_paths),
        custom_rules=tuple(custom_rules),
    )
