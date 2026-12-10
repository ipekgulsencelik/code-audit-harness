#!/usr/bin/env bash
# Runs the codeaudit CLI for the composite GitHub Action (action.yml).
# Inputs arrive as INPUT_* environment variables, never through ${{ }}
# interpolation, so input values cannot inject shell code. The CLI exit code
# is recorded as a step output and enforced by a later step, so that a SARIF
# report can still be uploaded when the audit fails.
set -euo pipefail

fail() { echo "::error title=CodeAudit Harness::$1"; exit 2; }

is_true() {
  case "$1" in
    true) return 0 ;;
    false | '') return 1 ;;
    *) fail "Expected true or false, got '$1'." ;;
  esac
}

case "$INPUT_FORMAT" in
  text) ext=txt ;;
  json) ext=json ;;
  sarif) ext=sarif ;;
  *) fail "format must be text, json or sarif, got '$INPUT_FORMAT'." ;;
esac

if is_true "$INPUT_UPLOAD_SARIF" && [[ "$INPUT_FORMAT" != sarif ]]; then
  fail "upload-sarif requires format: sarif."
fi

report="${INPUT_OUTPUT_FILE:-$RUNNER_TEMP/codeaudit-report.$ext}"
mkdir -p "$(dirname -- "$report")"

args=("$INPUT_PATH" --format "$INPUT_FORMAT" --fail-on "$INPUT_FAIL_ON")
[[ -n "$INPUT_GIT_BASE" ]] && args+=(--git-base "$INPUT_GIT_BASE")
is_true "$INPUT_GIT_TRUST_OWNER" && args+=(--git-trust-owner)
is_true "$INPUT_ALLOW_NO_PYTHON_CHANGES" && args+=(--allow-no-python-changes)
is_true "$INPUT_REQUIRE_TESTS" && args+=(--require-tests)
is_true "$INPUT_DESIGN_CHECKS" && args+=(--design-checks)
[[ -n "$INPUT_GRAPH_POLICY" ]] && args+=(--graph-policy "$INPUT_GRAPH_POLICY")
[[ -n "$INPUT_DEPENDENCY_LOCK" ]] && args+=(--dependency-lock "$INPUT_DEPENDENCY_LOCK")
for engine in ${INPUT_ENGINES//,/ }; do
  args+=(--engine "$engine")
done

set +e
"$CODEAUDIT_VENV/bin/codeaudit" "${args[@]}" > "$report"
code=$?
set -e

case "$code" in
  0) status=PASS ;;
  1) status=FAIL ;;
  *) status=INCOMPLETE ;;
esac

if [[ "$INPUT_FORMAT" == text ]]; then
  cat -- "$report"
else
  echo "Report written to $report"
fi
echo "CodeAudit Harness: $status (exit code $code)"

{
  echo "status=$status"
  echo "exit-code=$code"
  echo "report-file=$report"
} >> "$GITHUB_OUTPUT"

{
  echo "### CodeAudit Harness: $status"
  echo
  echo "Exit code \`$code\`, format \`$INPUT_FORMAT\`, fail-on \`$INPUT_FAIL_ON\`."
} >> "$GITHUB_STEP_SUMMARY"
