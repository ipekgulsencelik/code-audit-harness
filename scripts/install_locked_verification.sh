#!/usr/bin/env bash
# Trusted Linux CI checkout only. No target dependencies or configuration.
set -euo pipefail
umask 077
lock="$(python -m scripts.check_dependency_lock)"
venv="$(mktemp -d "$RUNNER_TEMP/codeaudit-locked.XXXXXXXX")"
python -m venv "$venv"
interpreter="$venv/bin/python"
"$interpreter" -m pip --isolated install --disable-pip-version-check --no-input --no-cache-dir --index-url https://pypi.org/simple --only-binary=:all: --require-hashes --ignore-installed -r "$lock"
# Local harness source is trusted. Build-system dependencies are not yet locked.
"$interpreter" -m pip --isolated install --disable-pip-version-check --no-input --index-url https://pypi.org/simple --no-deps -e ".[verification]"
"$interpreter" -m pip check
printf '%s\n' "$venv/bin" >> "$GITHUB_PATH"
printf '%s\n' "Locked verification dependencies installed."
