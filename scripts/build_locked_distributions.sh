#!/usr/bin/env bash
# Trusted repository packaging only; no audited code or publishing.
set -euo pipefail
umask 022
[[ "$RUNNER_TEMP" = /* && "$RUNNER_TEMP" != *$'\n'* && "$RUNNER_TEMP" != *$'\r'* ]]
cd "$(git rev-parse --show-toplevel)"
lock="$(python -m scripts.check_dependency_lock --profile build)"
work="$(mktemp -d "$RUNNER_TEMP/codeaudit-release.XXXXXXXX")"
evidence="$work/evidence"
mkdir "$evidence"
printf 'evidence-dir=%s\n' "$evidence" >> "$GITHUB_OUTPUT"
export SOURCE_DATE_EPOCH="$(git show -s --format=%ct HEAD)"
export TZ=UTC LC_ALL=C.UTF-8 PYTHONHASHSEED=0
git archive --format=tar HEAD > "$work/source.tar"
git rev-parse HEAD > "$evidence/source-commit.txt"
printf '%s\n' "$SOURCE_DATE_EPOCH" > "$evidence/source-date-epoch.txt"
cp -- "$lock" "$evidence/build-lock.txt"
for run in first second; do
  mkdir -p "$work/$run/source" "$evidence/$run" "$evidence/raw-$run"
  tar -xf "$work/source.tar" -C "$work/$run/source"
  python -m venv "$work/$run/venv"
  interpreter="$work/$run/venv/bin/python"
  "$interpreter" -m pip --isolated install --disable-pip-version-check --no-input --no-cache-dir --index-url https://pypi.org/simple --only-binary=:all: --require-hashes --ignore-installed -r "$lock"
  "$interpreter" -m pip check
  "$interpreter" -m build --no-isolation --outdir "$evidence/$run" "$work/$run/source"
  shopt -s nullglob
  sdists=("$evidence/$run/"*.tar.gz)
  [[ ${#sdists[@]} -eq 1 ]]
  raw="$evidence/raw-$run/$(basename "${sdists[0]}")"
  mv -- "${sdists[0]}" "$raw"
  "$interpreter" scripts/normalize_sdist.py "$raw" "${sdists[0]}" --epoch "$SOURCE_DATE_EPOCH"
  "$interpreter" -m twine check --strict "$evidence/$run/"*
done
python scripts/compare_builds.py "$evidence/first" "$evidence/second" | tee "$evidence/reproducibility.json"
# Smoke-test the final wheel in a separate fresh environment, outside source.
wheels=("$evidence/first/"*.whl)
[[ ${#wheels[@]} -eq 1 ]]
python -m venv "$work/smoke"
interpreter="$work/smoke/bin/python"
(
  cd "$work/smoke"
  "$interpreter" -m pip --isolated install --disable-pip-version-check --no-input --no-deps --no-index "${wheels[0]}"
  "$interpreter" -m pip check
  "$interpreter" -I -m codeaudit --help
  "$interpreter" -I -m codeaudit.sandbox_cli --help
)
# The normalized sdist must also install without resolving build dependencies.
sdists=("$evidence/first/"*.tar.gz)
[[ ${#sdists[@]} -eq 1 ]]
interpreter="$work/second/venv/bin/python"
(
  cd "$work/second"
  "$interpreter" -m pip --isolated install --disable-pip-version-check --no-input --no-deps --no-index --no-build-isolation "${sdists[0]}"
  "$interpreter" -m pip check
  "$interpreter" -I -m codeaudit --help
)
printf '%s\n' "Locked reproducible build and distribution smoke tests passed." > "$evidence/verification.txt"
# Only expose the exact compared final distribution directory on success.
printf 'dist-dir=%s\n' "$evidence/first" >> "$GITHUB_OUTPUT"
