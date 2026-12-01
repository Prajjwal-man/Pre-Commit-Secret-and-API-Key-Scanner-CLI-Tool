# SecretGuard

SecretGuard is an offline command-line scanner for secrets in Git changes. By
default it inspects only newly added lines in the Git index, so unstaged and
historical content do not block a commit.

## Install

```shell
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install -e ".[dev]"
```

## Commands

```shell
secretguard scan                 # scan added lines in the Git index
secretguard scan --all           # scan tracked and untracked, non-ignored files
secretguard scan --path src      # scan a working-tree path
secretguard scan --threshold 4.4
secretguard scan --format json
secretguard scan --warn-only     # report findings without blocking
secretguard init                 # create config and install a pre-commit hook
secretguard doctor               # check Git, hook, and .env ignore status
secretguard rules                # list built-in and configured rule names
```

`scan` exits with `0` for a clean scan, `1` when findings are present, or `2`
for a configuration/runtime error. `--warn-only` changes findings to exit `0`.
JSON output uses the same redaction as terminal output.

The scanner recognizes common AWS, GitHub, Google, and Stripe credentials, plus
secret-like assignments and quoted high-entropy strings. Inline
`secretguard: ignore` comments bypass detection on that line. Lock files,
minified JavaScript, and binary files are skipped by default. Staged `.env`
files (except `.env.example` and `.env.template`), private-key files, and
`id_rsa` are blocked by filename.

## Configuration

`secretguard init` creates `.secretguard.toml`. Example:

```toml
threshold = 4.2
ignored_paths = ["vendor/**"]

[[custom_rules]]
name = "Company token"
pattern = 'ACME_[A-Za-z0-9]{24}'
```

Configuration errors are reported as runtime errors (exit `2`). The generated
configuration is not ignored, so teams can commit it to share rules and
thresholds.

## Privacy

SecretGuard makes no network requests and collects no telemetry. Detected
values are masked before they enter findings or output. Git is invoked with
argument lists and without a shell.

# HAHAHAHA