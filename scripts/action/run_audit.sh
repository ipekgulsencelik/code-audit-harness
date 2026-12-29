#!/usr/bin/env bash
# Trusted workflow inputs; audited files are never installed or executed.
set -euo pipefail
set -f
umask 077

fail() { printf '::error title=CodeAudit Harness::%s\n' "$1"; exit 2; }

is_true() {
  case "$1" in
    true) return 0 ;;
    false | '') return 1 ;;
    *) fail "Expected a boolean input." ;;
  esac
}

case "$INPUT_FORMAT" in
  text) ext=txt ;;
  json) ext=json ;;
  sarif) ext=sarif ;;
  *) fail "Unsupported report format." ;;
esac
case "$INPUT_FAIL_ON" in
  low | medium | high | critical) ;;
  *) fail "Unsupported severity threshold." ;;
esac
if is_true "$INPUT_UPLOAD_SARIF" && [[ "$INPUT_FORMAT" != sarif ]]; then
  fail "upload-sarif requires format: sarif."
fi

# A caller may name the report, not choose an arbitrary filesystem destination.
# Each invocation owns its directory, including multiple calls in one job.
filename="${INPUT_OUTPUT_FILE:-codeaudit-report.$ext}"
[[ "$filename" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || fail "output-file must be a simple basename."
[[ "$RUNNER_TEMP" = /* && "$RUNNER_TEMP" != *$'\n'* && "$RUNNER_TEMP" != *$'\r'* ]] || fail "Invalid runner temp path."
report_dir="$(mktemp -d "$RUNNER_TEMP/codeaudit-report.XXXXXXXX")"
mkdir -m 700 "$report_dir/home" "$report_dir/tmp" "$report_dir/output"
report="$report_dir/output/$filename"

args=(--format "$INPUT_FORMAT" --fail-on "$INPUT_FAIL_ON")
[[ -n "$INPUT_GIT_BASE" ]] && args+=("--git-base=$INPUT_GIT_BASE")
is_true "$INPUT_GIT_TRUST_OWNER" && args+=(--git-trust-owner)
is_true "$INPUT_ALLOW_NO_PYTHON_CHANGES" && args+=(--allow-no-python-changes)
is_true "$INPUT_REQUIRE_TESTS" && args+=(--require-tests)
is_true "$INPUT_DESIGN_CHECKS" && args+=(--design-checks)
[[ -n "$INPUT_GRAPH_POLICY" ]] && args+=("--graph-policy=$INPUT_GRAPH_POLICY")
[[ -n "${INPUT_GRAPH_POLICY_SHA256:-}" ]] && args+=("--graph-policy-sha256=$INPUT_GRAPH_POLICY_SHA256")
[[ -n "$INPUT_DEPENDENCY_LOCK" ]] && args+=("--dependency-lock=$INPUT_DEPENDENCY_LOCK")
[[ "$INPUT_ENGINES" != *$'\n'* && "$INPUT_ENGINES" != *$'\r'* ]] || fail "Invalid engine list."
read -r -a engines <<< "${INPUT_ENGINES//,/ }"
for engine in "${engines[@]}"; do
  case "$engine" in
    ruff | bandit | mypy) args+=(--engine "$engine") ;;
    *) fail "Unsupported verification engine." ;;
  esac
done
args+=(-- "$INPUT_PATH")

set +e
env -i PATH=/usr/bin:/bin HOME="$report_dir/home" TMPDIR="$report_dir/tmp" \
  LANG=C.UTF-8 "$CODEAUDIT_VENV/bin/python" -I -m codeaudit "${args[@]}" > "$report" 2>/dev/null
code=$?
set -e

case "$code" in
  0) status=PASS ;;
  1) status=FAIL ;;
  2) status=INCOMPLETE ;;
  *) status=INCOMPLETE; code=2 ;;
esac

# A parser failure can produce no report. Do not offer an empty upload.
if [[ ! -s "$report" ]]; then
  status=INCOMPLETE
  code=2
  report=""
fi
if [[ "$INPUT_FORMAT" == text && -n "$report" ]]; then
  cat -- "$report"
fi
printf 'CodeAudit Harness: %s (exit code %s)\n' "$status" "$code"

{
  printf 'status=%s\n' "$status"
  printf 'exit-code=%s\n' "$code"
  printf 'report-file=%s\n' "$report"
} >> "$GITHUB_OUTPUT"

{
  printf '### CodeAudit Harness: %s\n\n' "$status"
  printf 'Exit code `%s`, format `%s`, fail-on `%s`.\n' "$code" "$INPUT_FORMAT" "$INPUT_FAIL_ON"
} >> "$GITHUB_STEP_SUMMARY"
