#!/usr/bin/env bash
set -Eeuo pipefail

script=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/protocol-test.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat > "$work/cargo" <<'CARGO'
#!/usr/bin/env bash
set -eu
while [[ "$1" != "--" ]]; do shift; done
shift
case $1 in
  protocol-ci-profile-validate) ;;
  protocol-suite-run)
    mkdir "$RUSTFS_PROTOCOL_TEST_RUN_ROOT"
    if [[ ${NO_SUMMARY:-0} == 0 ]]; then
      printf '{}\n' > "$RUSTFS_PROTOCOL_TEST_RUN_ROOT/protocol-suite-summary.json"
    fi
    exit "${SUITE_EXIT:-0}"
    ;;
  protocol-cert-verdict)
    [[ "$2" == "$RUSTFS_PROTOCOL_TEST_RUN_ROOT" && "$3" == "--strict-exit" ]]
    printf '%s\n' "$2" >> "$CERT_CALLS"
    cat "$CERT_INPUT"
    exit "${CERT_EXIT:-0}"
    ;;
  *) exit 1 ;;
esac
CARGO
chmod +x "$work/cargo"
export PATH="$work:$PATH"
export RUSTFS_PROTOCOL_TEST_ADMIN_ACCESS_KEY=test-id RUSTFS_PROTOCOL_TEST_ADMIN_SECRET_KEY=test-secret
export RUSTFS_PROTOCOL_TEST_DEDICATED=1 RUSTFS_PROTOCOL_TEST_TARGET_FINGERPRINT=fixture
export CERT_INPUT="$work/input.json" CERT_CALLS="$work/cert-calls"
base='{"status":"PASS","summary":{"total_checks":2,"passed":2,"failed":0,"skipped":0},
       "metrics":{"run_id":"current","profile":"external","not_run_cases":0,"expected_divergence_cases":0,
                  "cleanup_succeeded":true,"cleanup_leftovers":0}}'
suite=protocol/examples/oidc-keycloak.yaml

check() {
  local label=$1 expected=$2 change=$3 status
  export RUSTFS_PROTOCOL_TEST_RUN_ROOT="$work/$label"
  jq "$change" <<< "$base" > "$CERT_INPUT"
  if "$script" profile-run external "$suite" --require-all > "$work/out" 2>&1; then status=PASS; else status=FAIL; fi
  [[ "$status" == "$expected" ]] || { cat "$work/out"; exit 1; }
  jq -e --arg status "$expected" '.status == $status and .run_id == "current"' "$work/$label/required-profile.json" >/dev/null
}

check complete PASS '.'
check partial-skip FAIL '.summary.passed=1 | .summary.skipped=1'
check divergence FAIL '.metrics.expected_divergence_cases=1'
check explicit-failure FAIL '.summary.passed=1 | .summary.failed=1'
check cleanup-failure FAIL '.metrics.cleanup_succeeded=false'
check leftovers FAIL '.metrics.cleanup_leftovers=1'
check unexecuted FAIL '.metrics.not_run_cases=1'
check no-cases FAIL '.summary.total_checks=0 | .summary.passed=0'
check wrong-profile FAIL '.metrics.profile="smoke"'
CERT_EXIT=1 check all-skipped FAIL '.status="INCONCLUSIVE" | .summary.passed=0 | .summary.skipped=2'

# Even a passing certification cannot override a nonzero suite exit.
export RUSTFS_PROTOCOL_TEST_RUN_ROOT="$work/failed-suite"
printf '%s\n' "$base" > "$CERT_INPUT"
exit_code=0
SUITE_EXIT=23 "$script" profile-run external "$suite" --require-all > "$work/out" 2>&1 || exit_code=$?
test "$exit_code" = 23
jq -e '.status == "FAIL" and .suite_exit == 23' "$work/failed-suite/required-profile.json" >/dev/null
test "$(tail -n 1 "$CERT_CALLS")" = "$work/failed-suite/artifacts"

export RUSTFS_PROTOCOL_TEST_RUN_ROOT="$work/real-failure"
jq '.status="FAIL" | .summary.passed=1 | .summary.failed=1' <<< "$base" > "$CERT_INPUT"
exit_code=0
SUITE_EXIT=19 CERT_EXIT=1 "$script" profile-run external "$suite" --require-all > "$work/out" 2>&1 || exit_code=$?
test "$exit_code" = 19
jq -e '.status == "FAIL" and .failed == 1 and .suite_exit == 19' "$work/real-failure/required-profile.json" >/dev/null

calls=$(wc -l < "$CERT_CALLS")
export RUSTFS_PROTOCOL_TEST_RUN_ROOT="$work/preflight-failure"
exit_code=0
NO_SUMMARY=1 SUITE_EXIT=17 "$script" profile-run external "$suite" --require-all > "$work/out" 2>&1 || exit_code=$?
test "$exit_code" = 17
test ! -e "$work/preflight-failure/required-profile.json"
test "$(wc -l < "$CERT_CALLS")" = "$calls"

# Existing evidence belongs to the previous invocation.
export RUSTFS_PROTOCOL_TEST_RUN_ROOT="$work/complete"
if "$script" profile-run external "$suite" --require-all > "$work/out" 2>&1; then exit 1; fi
test "$(wc -l < "$CERT_CALLS")" = "$calls"
jq -e '.status == "PASS"' "$work/complete/required-profile.json" >/dev/null
# Ordinary runs keep the suite's exit status when the identity provider is optional.
export RUSTFS_PROTOCOL_TEST_RUN_ROOT="$work/optional"
CERT_EXIT=1 "$script" profile-run external "$suite"
test ! -e "$work/optional/required-profile.json"
