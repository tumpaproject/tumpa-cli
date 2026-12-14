#!/usr/bin/env bash
# Run in WSL after a native Windows build. Optional argument: directory of EXEs.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
bindir=$(cd "${1:-$repo/target/debug}" && pwd)
work=$(mktemp -d)
# SQLite stays on the Windows volume. Git creates its signature file inside WSL.
dbdir=$(mktemp -d "$bindir/wsl-git-test-XXXXXXXX")
trap 'rm -rf -- "$work" "$dbdir"' EXIT
mkdir "$work/bin" "$work/git repo"
wrapper="$bindir/tumpa-wsl"
if [[ ! -f "$wrapper" ]]; then
    wrapper="$repo/contrib/wsl/tumpa-wsl"
fi
for tool in tcli tclig; do
    install -m755 "$wrapper" "$work/bin/$tool"
done
export PATH="$work/bin:$bindir:$PATH"
export TUMPA_KEYSTORE="$dbdir/test keys.db" TUMPA_PASSPHRASE=redhat
export WSLENV="TUMPA_KEYSTORE/pw:TUMPA_PASSPHRASE/w${WSLENV:+:$WSLENV}"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
tcli import - < "$repo/tests/keys/v4_x25519_cs_primary.asc"
cd "$work/git repo"
git init -q
git config user.name "WSL test"
git config user.email wsl@example.invalid
git config gpg.format openpgp
git config gpg.openpgp.program "$work/bin/tclig"
fingerprint=605D5E93B30357B5F15378D3102F0E908B001D4F
git config user.signingkey "$fingerprint"
blob=$(printf 'payload\0\377\n' | git hash-object -w --stdin)
git tag -s -m 'WSL signing test' wsl-test "$blob"
git verify-tag wsl-test

# Verify opaque stdin and a distro-local signature path containing spaces.
printf 'payload\0\377\r\n' > payload
tclig --armor --detach-sign -u "$fingerprint" < payload > "payload signature.asc"
tclig --verify "$PWD/payload signature.asc" - < payload
if tclig --verify "$PWD/payload signature.asc" - <<< changed; then
    echo "Expected verification of modified bytes to fail" >&2
    exit 1
fi
