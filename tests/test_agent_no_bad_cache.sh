#!/bin/bash
# Regression test for tumpa-cli issue #19:
# https://github.com/tumpaproject/tumpa-cli/issues/19
#
# The unified agent must NOT cache a PIN / passphrase that turned out to
# be wrong. Pre-fix, get_passphrase eagerly cached every value it
# produced from TUMPA_PASSPHRASE / pinentry / terminal, *before*
# verifying it via sign / decrypt. A single typo would then poison the
# cache and either silently fail every subsequent op (software keys) or
# burn through a card's three PIN attempts.
#
# This script exercises that path with software-key signing using
# TUMPA_PASSPHRASE as a non-interactive driver.
#
# Usage:
#   TUMPA_PASSPHRASE="<correct>" ./tests/test_agent_no_bad_cache.sh [FINGERPRINT]

set -euo pipefail

# --- Locate binaries ---

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
TCLI="$PROJECT_DIR/target/debug/tcli"
TCLIG="$PROJECT_DIR/target/debug/tclig"

if [[ ! -x "$TCLI" || ! -x "$TCLIG" ]]; then
    echo "ERROR: tcli/tclig not built. Run 'cargo build' first."
    exit 1
fi

if [[ -z "${TUMPA_PASSPHRASE:-}" ]]; then
    echo "ERROR: TUMPA_PASSPHRASE must hold the correct passphrase."
    exit 1
fi

WRONG_PASS="definitely-not-the-passphrase-${RANDOM}-${RANDOM}"

# --- Pick a signing key ---

if [[ -n "${1:-}" ]]; then
    KEY_FP="$1"
else
    KEY_FP=$("$TCLI" list 2>/dev/null \
        | grep "^sec" | head -1 | awk '{print $2}' || true)
fi
if [[ -z "$KEY_FP" ]]; then
    echo "ERROR: No secret key found in tumpa keystore."
    exit 1
fi
echo "Using key: $KEY_FP"

# --- Hermetic HOME so the real user agent isn't touched ---

ORIG_HOME="${HOME}"
ORIG_KEYSTORE="${TUMPA_KEYSTORE:-$ORIG_HOME/.tumpa/keys.db}"
TEST_HOME=$(mktemp -d)
mkdir -p "$TEST_HOME/.tumpa"
export HOME="$TEST_HOME"
export TUMPA_KEYSTORE="$ORIG_KEYSTORE"

AGENT_PID=""
DATA_FILE="$TEST_HOME/message"
echo "regression test for issue #19" > "$DATA_FILE"

# Called by the EXIT trap, including after an explicit exit status.
# shellcheck disable=SC2317
cleanup() {
    if [[ -n "$AGENT_PID" ]] && kill -0 "$AGENT_PID" 2>/dev/null; then
        kill "$AGENT_PID" 2>/dev/null || true
        wait "$AGENT_PID" 2>/dev/null || true
    fi
    rm -rf "$TEST_HOME"
}
trap cleanup EXIT

# A cache miss in step 3 must fail the test without prompting a user.
# Both the agent and the client honor PINENTRY_PROGRAM.
export PINENTRY_PROGRAM="$TEST_HOME/cancel-pinentry"
cat > "$PINENTRY_PROGRAM" <<'EOF'
#!/bin/sh
echo OK
while IFS= read -r command; do
    case "$command" in
        GETPIN) echo 'ERR 83886179 Operation cancelled'; exit 0 ;;
        BYE) exit 0 ;;
        *) echo OK ;;
    esac
done
EOF
chmod 700 "$PINENTRY_PROGRAM"

# --- Start the agent in our hermetic HOME ---

# Strip TUMPA_PASSPHRASE from the agent's own env: the agent doesn't
# consult it, but leaving it set would obscure intent.
env -u TUMPA_PASSPHRASE "$TCLI" agent >/dev/null 2>&1 &
AGENT_PID=$!

SOCKET="$HOME/.tumpa/agent.sock"
for _ in $(seq 1 50); do
    if [[ -S "$SOCKET" ]]; then
        break
    fi
    sleep 0.1
done
if [[ ! -S "$SOCKET" ]]; then
    echo "ERROR: agent did not bind $SOCKET within 5s."
    exit 1
fi

# --- Test helpers ---

PASS_COUNT=0
FAIL_COUNT=0

check_sign() {
    local expected="$1" name="$2" result
    echo -n "  $name ... "
    if "$TCLIG" -bsau "$KEY_FP" < "$DATA_FILE" > /dev/null 2>&1; then
        result=success
    else
        result=failure
    fi
    if [[ "$result" == "$expected" ]]; then
        echo "OK"; PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "FAIL (expected $expected)"; FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

# --- Tests ---

echo ""
echo "=== Issue #19: agent must not cache wrong passphrase ==="
echo ""

# 1. A wrong passphrase must fail signing.
TUMPA_PASSPHRASE="$WRONG_PASS" check_sign failure "[1] sign with wrong passphrase fails"

# 2. Immediately after, the correct passphrase must succeed.
#    Pre-fix, step 1 cached the wrong value under the fingerprint and
#    get_passphrase preferred cache over env → this would also fail.
check_sign success "[2] sign with correct passphrase succeeds"

# 3. With TUMPA_PASSPHRASE unset, signing must still succeed because
#    the correct value from step 2 is now cached. Guards against an
#    over-zealous fix that also disables caching of good values.
unset TUMPA_PASSPHRASE
check_sign success "[3] re-sign uses cached good passphrase"

# --- Summary ---

echo ""
echo "=== Results: $PASS_COUNT passed, $FAIL_COUNT failed ==="
exit "$FAIL_COUNT"
