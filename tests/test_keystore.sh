#!/bin/bash
# Integration tests for tcli key management subcommands:
#   import, export, describe, delete, search, fetch
#
# Prerequisites:
#   - tcli built (cargo build)
#   - Test key files in tests/keys/
#   - Network access for the WKD checks
#
# Usage:
#   ./tests/test_keystore.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
TCLI="$PROJECT_DIR/target/debug/tcli"
KEYS_DIR="$SCRIPT_DIR/keys"

if [[ ! -x "$TCLI" ]]; then
    echo "ERROR: tcli not found at $TCLI"
    echo "Run 'cargo build' first."
    exit 1
fi

# Importing the fixture directory also imports a secret key. Keep it
# out of both the user's keystore and the signing suites' test keystore.
TEST_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_DIR"' EXIT
export HOME="$TEST_DIR" TUMPA_KEYSTORE="$TEST_DIR/single.db"
unset TUMPA_DIR TUMPA_PASSPHRASE

PASS_COUNT=0
FAIL_COUNT=0

run_test() {
    local name="$1"
    shift
    echo -n "  $name ... "
    if "$@" >/dev/null 2>&1; then
        echo "OK"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "FAIL"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

test_output_contains() {
    local name="$1"
    local expected="$2"
    shift 2
    echo -n "  $name ... "
    local actual
    actual=$("$@" 2>&1) || true
    if echo "$actual" | grep -q "$expected"; then
        echo "OK"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "FAIL (expected '$expected' in output)"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

test_output_not_contains() {
    local name="$1"
    local expected="$2"
    shift 2
    echo -n "  $name ... "
    # Binary exports can contain NULs, which a shell variable drops.
    if "$@" > "$TEST_DIR/output" 2>&1 && ! grep -aq "$expected" "$TEST_DIR/output"; then
        echo "OK"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "FAIL (command failed or unexpected '$expected' in output)"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

# Known test key fingerprints (from tests/keys/)
FP_PUBLIC="F4F388BBB194925AE301F844C52B42177857DD79"       # public.asc - test user <test@gmail.com>
FP_HELLOPUBLIC="F51C310E02DC1B7771E176D8A1C5C364EB5B9A20"  # hellopublic.asc - Test User2 <random@example.com>
FP_CV25519="5286C32E7C71E14C4C82F9AE0B207108925CB162"      # cv25519.pub - Good Person2 <gp2@example.com>
FP_NISTP384="4050DD42CAC3C77A44D79962FD7E0629AB6F9641"     # nistp384.pub - Rusty Python <nistp384@example.com>

echo ""
echo "=== tcli key management tests ==="
echo ""

# ----------------------------------------------------------
echo "[1] Import"
# ----------------------------------------------------------

run_test "import single file" "$TCLI" import "$KEYS_DIR/public.asc"
test_output_contains "import reports count" "Imported 1 new, 0 updated, 0 failed" "$TCLI" import "$KEYS_DIR/hellopublic.asc"

# Import same file again — merge is idempotent, so a byte-identical
# re-import reports "Unchanged" (still counted under the updated tally).
test_output_contains "import re-import unchanged" "Unchanged $FP_PUBLIC" "$TCLI" import "$KEYS_DIR/public.asc"
test_output_contains "import re-import reports count" "0 new, 1 updated" "$TCLI" import "$KEYS_DIR/public.asc"

# Import from directory
export TUMPA_KEYSTORE="$TEST_DIR/directory.db"
test_output_contains "import directory" "Imported 6 new, 0 updated, 0 failed" "$TCLI" import "$KEYS_DIR"

# Import multiple files
export TUMPA_KEYSTORE="$TEST_DIR/multiple.db"
test_output_contains "import multiple files" "Imported 2 new, 0 updated, 0 failed" "$TCLI" import "$KEYS_DIR/public.asc" "$KEYS_DIR/cv25519.pub"

echo ""

# ----------------------------------------------------------
echo "[2] Info"
# ----------------------------------------------------------

# Make sure keys are imported
"$TCLI" import "$KEYS_DIR" >/dev/null 2>&1

test_output_contains "info shows fingerprint" "$FP_PUBLIC" "$TCLI" describe "$FP_PUBLIC"
test_output_contains "info shows UID" "test user" "$TCLI" describe "$FP_PUBLIC"
test_output_contains "info shows Created timestamp" "Created:" "$TCLI" describe "$FP_PUBLIC"
test_output_contains "info shows UTC" "UTC" "$TCLI" describe "$FP_PUBLIC"
test_output_contains "info shows Subkeys" "Subkeys:" "$TCLI" describe "$FP_PUBLIC"
test_output_contains "info shows key type" "pub " "$TCLI" describe "$FP_PUBLIC"

# Cv25519 key should show EdDSA
test_output_contains "info cv25519 shows algo" "EdDSA" "$TCLI" describe "$FP_CV25519"

# NistP384 key should show ECDSA or ECDH
test_output_contains "info nistp384 shows algo" "ECDSA\|ECDH" "$TCLI" describe "$FP_NISTP384"

# Info by short key ID (last 16 chars)
SHORT_ID="${FP_PUBLIC:24}"
test_output_contains "info by key ID" "$FP_PUBLIC" "$TCLI" describe "$SHORT_ID"

echo ""

# ----------------------------------------------------------
echo "[2b] Desc (info for a file that isn't in the keystore)"
# ----------------------------------------------------------

# --desc reads a key file directly (no keystore access) and renders
# the same format as --info. Verify it works without the key being
# imported.

# Run against an empty database so a lookup cannot mask a file error.
export TUMPA_KEYSTORE="$TEST_DIR/describe.db"

test_output_contains "desc shows fingerprint (armored)" \
    "$FP_PUBLIC" "$TCLI" describe "$KEYS_DIR/public.asc"
test_output_contains "desc shows UID (armored)" \
    "test user" "$TCLI" describe "$KEYS_DIR/public.asc"
test_output_contains "desc shows Created (armored)" \
    "Created:" "$TCLI" describe "$KEYS_DIR/public.asc"
test_output_contains "desc shows Subkeys (armored)" \
    "Subkeys:" "$TCLI" describe "$KEYS_DIR/public.asc"
test_output_contains "desc shows pub marker (public cert)" \
    "^pub " "$TCLI" describe "$KEYS_DIR/public.asc"

# Binary (non-armored) .pub also works.
test_output_contains "desc shows fingerprint (binary)" \
    "$FP_CV25519" "$TCLI" describe "$KEYS_DIR/cv25519.pub"

# --desc must NOT import the file into the keystore.
"$TCLI" describe "$KEYS_DIR/public.asc" >/dev/null 2>&1
test_output_not_contains "desc does not import key" \
    "$FP_PUBLIC" "$TCLI" list

# Missing file yields an error and non-zero exit.
echo -n "  desc fails on missing file ... "
if "$TCLI" describe "$TEST_DIR/nonexistent.asc" >/dev/null 2>&1; then
    echo "FAIL (expected non-zero exit)"
    FAIL_COUNT=$((FAIL_COUNT + 1))
else
    echo "OK"
    PASS_COUNT=$((PASS_COUNT + 1))
fi

# Non-key file yields an error.
NONKEY="$TEST_DIR/nonkey"
echo "not a key" > "$NONKEY"
echo -n "  desc fails on non-key file ... "
if "$TCLI" describe "$NONKEY" >/dev/null 2>&1; then
    echo "FAIL (expected non-zero exit)"
    FAIL_COUNT=$((FAIL_COUNT + 1))
else
    echo "OK"
    PASS_COUNT=$((PASS_COUNT + 1))
fi
rm -f "$NONKEY"

# Restore keystore state for the subsequent sections.
"$TCLI" import "$KEYS_DIR" >/dev/null 2>&1

echo ""

# ----------------------------------------------------------
echo "[3] Export"
# ----------------------------------------------------------

EXPORT_DIR="$TEST_DIR/export"
mkdir "$EXPORT_DIR"

# Export armored (default)
run_test "export armored to stdout" "$TCLI" export "$FP_PUBLIC"
test_output_contains "export armored has header" "BEGIN PGP PUBLIC KEY BLOCK" "$TCLI" export "$FP_PUBLIC"

# Export to file
run_test "export to file" "$TCLI" export "$FP_PUBLIC" -o "$EXPORT_DIR/exported.asc"
echo -n "  exported file exists ... "
if [[ -f "$EXPORT_DIR/exported.asc" ]]; then
    echo "OK"
    PASS_COUNT=$((PASS_COUNT + 1))
else
    echo "FAIL"
    FAIL_COUNT=$((FAIL_COUNT + 1))
fi
test_output_contains "exported file has header" "BEGIN PGP PUBLIC KEY BLOCK" cat "$EXPORT_DIR/exported.asc"

# Export binary
run_test "export binary to file" "$TCLI" export "$FP_PUBLIC" --binary -o "$EXPORT_DIR/exported.gpg"
echo -n "  binary file exists ... "
if [[ -f "$EXPORT_DIR/exported.gpg" ]]; then
    echo "OK"
    PASS_COUNT=$((PASS_COUNT + 1))
else
    echo "FAIL"
    FAIL_COUNT=$((FAIL_COUNT + 1))
fi
# Binary should NOT have the ASCII header
test_output_not_contains "binary has no ASCII header" "BEGIN PGP" cat "$EXPORT_DIR/exported.gpg"

# Re-import exported key (round-trip)
"$TCLI" delete "$FP_PUBLIC" -f >/dev/null 2>&1
run_test "import exported armored" "$TCLI" import "$EXPORT_DIR/exported.asc"
"$TCLI" delete "$FP_PUBLIC" -f >/dev/null 2>&1
run_test "import exported binary" "$TCLI" import "$EXPORT_DIR/exported.gpg"

echo ""

# ----------------------------------------------------------
echo "[4] Search"
# ----------------------------------------------------------

# Re-import all keys
"$TCLI" import "$KEYS_DIR" >/dev/null 2>&1

test_output_contains "search by name" "$FP_PUBLIC" "$TCLI" search "test user"
test_output_contains "search by partial name" "$FP_CV25519" "$TCLI" search "Good Person"
test_output_contains "search shows count" "key(s) found" "$TCLI" search "test"
test_output_contains "search no results" "No keys found" "$TCLI" search "nonexistent_xyz_12345"

# Search by email (--email flag means --search value is treated as email)
test_output_contains "search by email" "$FP_HELLOPUBLIC" "$TCLI" search "random@example.com" --email
test_output_contains "search email no results" "No keys found" "$TCLI" search "nobody@nowhere.invalid" --email

echo ""

# ----------------------------------------------------------
echo "[5] Delete"
# ----------------------------------------------------------

# Delete with --force
run_test "delete with force" "$TCLI" delete "$FP_HELLOPUBLIC" -f
test_output_contains "deleted key gone from list" "No keys found" "$TCLI" search "random@example.com"

# Delete non-existent key
echo -n "  delete non-existent key fails ... "
if "$TCLI" delete "0000000000000000000000000000000000000000" -f >/dev/null 2>&1; then
    echo "FAIL (should have failed)"
    FAIL_COUNT=$((FAIL_COUNT + 1))
else
    echo "OK"
    PASS_COUNT=$((PASS_COUNT + 1))
fi

echo ""

# ----------------------------------------------------------
echo "[6] Import edge cases"
# ----------------------------------------------------------

# Import non-existent file
echo -n "  import non-existent file ... "
if ! OUTPUT=$("$TCLI" import "$TEST_DIR/missing.asc" 2>&1) &&
    grep -q "1 failed" <<< "$OUTPUT"; then
    echo "OK (reports failure)"
    PASS_COUNT=$((PASS_COUNT + 1))
else
    echo "FAIL"
    FAIL_COUNT=$((FAIL_COUNT + 1))
fi

# Import non-key file
echo -n "  import non-key file ... "
echo "not a key" > "$EXPORT_DIR/notakey.asc"
if ! OUTPUT=$("$TCLI" import "$EXPORT_DIR/notakey.asc" 2>&1) &&
    grep -q "1 failed" <<< "$OUTPUT"; then
    echo "OK (reports failure)"
    PASS_COUNT=$((PASS_COUNT + 1))
else
    echo "FAIL"
    FAIL_COUNT=$((FAIL_COUNT + 1))
fi

# Import empty directory (with --recursive, no key files)
mkdir -p "$EXPORT_DIR/emptydir"
test_output_contains "import empty dir" "Imported 0" "$TCLI" import "$EXPORT_DIR/emptydir"

# ----------------------------------------------------------
echo "[7] Fetch (WKD)"
# ----------------------------------------------------------

FP_KUSHAL="A85FF376759C994A8A1168D8D8219C8C43F6C5E1"

# Dry run — should show info but NOT import
test_output_contains "fetch dry-run shows fingerprint" "$FP_KUSHAL" "$TCLI" fetch "mail@kushaldas.in" --dry-run
test_output_contains "fetch dry-run shows UID" "Kushal Das" "$TCLI" fetch "mail@kushaldas.in" --dry-run
test_output_contains "fetch dry-run shows algo" "RSA" "$TCLI" fetch "mail@kushaldas.in" --dry-run
test_output_contains "fetch dry-run shows subkeys" "Subkeys:" "$TCLI" fetch "mail@kushaldas.in" --dry-run
test_output_contains "fetch dry-run shows capabilities" "sign" "$TCLI" fetch "mail@kushaldas.in" --dry-run
test_output_contains "fetch dry-run shows UTC" "UTC" "$TCLI" fetch "mail@kushaldas.in" --dry-run

echo ""

echo "=== Results: $PASS_COUNT passed, $FAIL_COUNT failed ==="

if [[ "$FAIL_COUNT" -gt 0 ]]; then
    exit 1
fi
