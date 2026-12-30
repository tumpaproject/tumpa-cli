#!/usr/bin/env bash
# Interoperability with genuine GnuPG. All homes, keys and data are
# disposable. Set GPG to the real binary if gpg is a tclig symlink.
set -euo pipefail
umask 077

root=$(cd "$(dirname "$0")/.." && pwd)
tclig=${TCLIG:-"$root/target/debug/tclig"}
tcli=${TCLI:-"$root/target/debug/tcli"}
gpg=${GPG:-$(command -v gpg)}
tmp=$(mktemp -d)
export HOME="$tmp" GNUPGHOME="$tmp/gnupg"
export TUMPA_KEYSTORE="$tmp/default/keys.db"
export LC_ALL=C
unset TUMPA_PASSPHRASE TUMPA_DIR
mkdir "$GNUPGHOME"
cleanup() {
    gpgconf --homedir "$GNUPGHOME" --kill all 2>/dev/null || true
    rm -rf "$tmp"
}
trap cleanup EXIT
cd "$tmp"

if [[ $("$gpg" --version) != *"(GnuPG)"* ]]; then
    echo "Set GPG to a genuine GnuPG executable" >&2
    exit 1
fi

printf '%s\n' 'disposable test passphrase' > passphrase
g() {
    "$gpg" --batch --yes --no-symkey-cache --pinentry-mode loopback \
        --passphrase-file passphrase \
        --default-preference-list 'AES256 SHA256 ZLIB' "$@"
}
t() {
    "$tclig" --batch --homedir "$tmp/tumpa" "$@"
}
fingerprints() {
    awk -F: '$1 == "fpr" { print $10 }' | sort
}
key_fields() {
    # Type, size, algorithm, key ID, creation time, expiration.
    awk -F: '$1 == "pub" || $1 == "sub" { print $1,$3,$4,$5,$6,$7 }' | sort
}

echo "Generate a transferable GnuPG key and an encryption subkey"
uid='Test Signer <test-signer@example.invalid>'
g --quick-generate-key "$uid" ed25519 sign 1d
fp=$(g --with-colons -k | awk -F: '/^fpr:/ && !fp {fp=$10} END {print fp}')
[[ -n $fp ]]
g --export "$fp" > primary.pgp
g --quick-add-key "$fp" cv25519 encr 1d
g --export "$fp" > subkey.pgp
g --quick-add-uid "$fp" 'Second user ID <second@example.invalid>'
g --import "$root/tests/keys/public.asc"
g --export > ring.pgp
g --armor --export-secret-keys "$fp" > secret.asc

echo "Compare binary imports, secret upgrades and fingerprints"
t --status-fd 3 --import < ring.pgp 3> status > stdout
[[ ! -s stdout ]]
grep -q "IMPORT_OK 1 $fp" status
grep -q 'IMPORT_RES 2 0 2 ' status
t --status-fd 3 --import secret.asc 3> status
grep -q "IMPORT_OK 0 $fp" status
grep -q "IMPORT_OK 17 $fp" status
grep -q 'IMPORT_RES 1 0 0 0 1 0 0 0 0 1 1 0 0 0 0' status
t --import ring.pgp
g --with-colons --fingerprint | fingerprints > expected
t --with-colons --fingerprint | fingerprints > actual
cmp expected actual
g --with-colons -K "$fp" | fingerprints > secret-expected
t --with-colons -K "$fp" | fingerprints > secret-actual
cmp secret-expected secret-actual
[[ ! -e $TUMPA_KEYSTORE ]]

echo "Use the imported secret key in its isolated home"
printf 'test message\n' > clear
g --recipient "$fp" --encrypt < clear > public-message.gpg
TUMPA_PASSPHRASE=$(< passphrase) t -d public-message.gpg | cmp clear -
t --status-fd 3 --recipient "$fp" --encrypt < clear > from-tclig 3> status
grep -Fxq "[GNUPG:] KEY_CONSIDERED $fp 0" status
grep -Fxq '[GNUPG:] BEGIN_ENCRYPTION 2 9' status
grep -Fxq '[GNUPG:] END_ENCRYPTION' status
g --decrypt from-tclig | cmp clear -
[[ ! -e $TUMPA_KEYSTORE ]]

echo "Check status records for incremental subkey and user ID updates"
update() {
    "$tclig" --homedir "$tmp/updates" --quiet --status-fd 1 --import "$@"
}
update primary.pgp > status
grep -q "IMPORT_OK 1 $fp" status
update subkey.pgp > status
grep -q "IMPORT_OK 12 $fp" status
grep -q 'IMPORT_RES 1 0 0 0 0 0 1 1 ' status
g --export "$fp" | update > status
grep -q "IMPORT_OK 6 $fp" status
grep -q 'IMPORT_RES 1 0 0 0 0 1 0 1 ' status

echo "Read tclig exports with GnuPG and inspect public packets"
t --armor --export > public.asc
g --with-colons --show-keys public.asc | fingerprints > actual
cmp expected actual
t --export "$fp" > public.pgp
"$tcli" --keystore "$tmp/tumpa/keys.db" export --binary "$fp" \
    > tcli.pgp
cmp public.pgp tcli.pgp
t --export '<SECOND@example.invalid>' | cmp public.pgp -
for exact in "$fp!" '26648D2F!' 'D46ED4F6!'; do
    g --export "$exact" | g --with-colons --show-keys | fingerprints > expected
    t --export "$exact" | g --with-colons --show-keys | fingerprints > actual
    cmp expected actual
done
g --list-packets public.pgp > packets
grep -q '^:public key packet:' packets
grep -q '^:public sub key packet:' packets
if grep -q '^:secret' packets; then
    echo "Public export contained secret packets" >&2
    exit 1
fi

echo "Compare dearmoring byte for byte"
g --dearmor < public.asc > expected
t --dearmor public.asc
cmp expected public.asc.gpg
g --armor --export > gpg.asc
t --dearmor -o - gpg.asc | cmp ring.pgp -

echo "Compare fingerprint listings for Ed25519, NIST P-384 and RSA"
fixtures=("$root/tests/keys/"{public.asc,nistp384.pub,hellopublic.asc})
g --with-colons --show-keys "${fixtures[@]}" | key_fields > expected
"$tclig" --homedir "$tmp/fields" --quiet --import "${fixtures[@]}"
"$tclig" --homedir "$tmp/fields" --with-colons --fingerprint \
    | key_fields > actual
cmp expected actual
"$tclig" --homedir "$tmp/fields" --fingerprint > listing
grep -q '^pub   rsa4096 ' listing
grep -q '^pub   nistp384 ' listing
grep -q '^sub   cv25519 ' listing

echo "Merge a new third-party certification and preserve it on export"
fixture=F4F388BBB194925AE301F844C52B42177857DD79
g --local-user "$fp" --quick-sign-key "$fixture" > /dev/null
g --export "$fixture" | t --status-fd 1 --import > status
grep -q "IMPORT_OK 4 $fixture" status
t --export "$fixture" | g --list-packets > packets
grep -q "keyid ${fp: -16}" packets

echo "Cross-decrypt binary and armored messages in both directions"
head -c 70000 /dev/urandom > original
for flag in --symmetric -ac; do
    t --passphrase-fd 4 --status-fd 3 "$flag" 3> status \
        4< passphrase < original > from-tclig
    grep -q 'BEGIN_ENCRYPTION 2 9' status
    grep -q 'END_ENCRYPTION' status
    g --decrypt from-tclig | cmp original -
    g --compress-algo ZLIB "$flag" < original > from-gpg
    t --passphrase-file passphrase -d < from-gpg | cmp original -
done

echo "Check passphrase precedence and escaped plaintext metadata"
g --cipher-algo AES128 --s2k-digest-algo SHA256 --s2k-count 65536 \
    --set-filename $'part 1%\n[GNUPG:] test' -c < original > named.gpg
cat passphrase passphrase > two-lines
exec 4< two-lines
TUMPA_PASSPHRASE=ignored t --passphrase-fd 0 --status-fd 3 \
    -d named.gpg 3> status <&4 | cmp original -
# The next command must still be able to read the second line.
t --passphrase-fd 4 -d named.gpg | cmp original -
exec 4<&-
grep -q 'NEED_PASSPHRASE_SYM 7 3 8' status
grep -q 'DECRYPTION_INFO 2 7 0' status
grep -Fq 'part%201%25%0A[GNUPG:]%20test' status
if grep -Fqx '[GNUPG:] test' status; then
    echo "Unescaped plaintext filename on status descriptor" >&2
    exit 1
fi

if "$gpg" --dump-options | grep -Fx -- '--force-aead' > /dev/null; then
    echo "Decrypt a GnuPG OCB message and reject a truncated copy"
    g --force-aead --s2k-count 65536 -c < original > ocb.gpg
    t --passphrase-file passphrase --status-fd 3 -d ocb.gpg \
        3> status | cmp original -
    grep -q 'DECRYPTION_INFO 0 9 2' status
    head -c 69999 ocb.gpg > truncated.gpg
    if t --passphrase-file passphrase -d truncated.gpg > plaintext; then
        echo "Accepted a truncated message" >&2
        exit 1
    fi
    [[ ! -s plaintext ]]
fi

echo "Verify a signature inside a passphrase-encrypted GnuPG message"
g --s2k-count 65536 --local-user "$fp" --sign --symmetric \
    < original > signed.gpg
t --passphrase-file passphrase --verify-decrypt -d signed.gpg \
    2> status | cmp original -
grep -q '^\[GNUPG:\] GOODSIG ' status
if "$tclig" --homedir "$tmp/empty" --passphrase-file passphrase \
    --status-fd 3 --verify-decrypt -d signed.gpg 3> status > plaintext; then
    echo "Verified a signature without the signer's public key" >&2
    exit 1
fi
cmp original plaintext
grep -q 'DECRYPTION_OKAY' status
grep -q "NO_PUBKEY ${fp: -16}" status

echo "Restore a subkey-only backup and later add the real primary"
restore() {
    "$tclig" --batch --homedir "$tmp/restore" "$@"
}
g --export-secret-subkeys "$fp" > partial.pgp
restore --import partial.pgp
secret_availability() {
    restore -K "$fp" | awk -F: '$1 == "sec" || $1 == "ssb" {print $1, $15}'
}
printf 'sec #\nssb +\n' > expected
secret_availability > actual
cmp expected actual
restore -K --fingerprint "$fp" > listing
grep -q '^sec# ' listing
grep -q '^ssb   ' listing
cat > unexpected-pinentry <<'EOF'
#!/bin/sh
touch prompted
echo OK
while IFS= read -r command; do
    case "$command" in
        GETPIN) echo 'ERR 83886179 Operation cancelled'; exit 0 ;;
        BYE) exit 0 ;;
        *) echo OK ;;
    esac
done
EOF
chmod 700 unexpected-pinentry
if PINENTRY_PROGRAM="$tmp/unexpected-pinentry" restore -bu "$fp" < clear > unavailable.sig; then
    echo "Signed using an unavailable primary" >&2
    exit 1
fi
[[ ! -e prompted && ! -s unavailable.sig ]]
if TUMPA_PASSPHRASE=wrong restore -d public-message.gpg > plaintext; then
    echo "Decrypted with an incorrect subkey passphrase" >&2
    exit 1
fi
[[ ! -s plaintext ]]
TUMPA_PASSPHRASE=$(< passphrase) restore -d public-message.gpg | cmp clear -
TUMPA_PASSPHRASE=$(< passphrase) restore --verify-decrypt -d public-message.gpg | cmp clear -
if "$gpg" --dump-options | grep -Fx -- '--force-aead' > /dev/null; then
    echo "Decrypt GnuPG tag 20 with an offline primary and a local subkey"
    g --force-aead --recipient "$fp" --encrypt < original > public-ocb.gpg
    if TUMPA_PASSPHRASE=wrong restore -d public-ocb.gpg > plaintext; then
        echo "Decrypted an OCB message with an incorrect subkey passphrase" >&2
        exit 1
    fi
    [[ ! -s plaintext ]]
    TUMPA_PASSPHRASE=$(< passphrase) restore -d public-ocb.gpg | cmp original -
    g --force-aead --local-user "$fp" --recipient "$fp" --sign --encrypt --armor \
        < clear > signed-ocb.asc
    TUMPA_PASSPHRASE=$(< passphrase) t --verify-decrypt -d signed-ocb.asc \
        2> status | cmp clear -
    grep -q '^\[GNUPG:\] GOODSIG ' status
    size=$(wc -c < public-ocb.gpg)
    head -c "$((size - 1))" public-ocb.gpg > truncated.gpg
    if TUMPA_PASSPHRASE=$(< passphrase) t -d truncated.gpg > plaintext; then
        echo "Accepted a truncated public-key OCB message" >&2
        exit 1
    fi
    [[ ! -s plaintext ]]
fi
restore --status-fd 1 --import secret.asc > status
grep -q "IMPORT_OK 17 $fp" status
restore --status-fd 1 --import partial.pgp > status
grep -q "IMPORT_OK 16 $fp" status
printf 'sec +\nssb +\n' > expected
secret_availability > actual
cmp expected actual
restore -K --fingerprint "$fp" > listing
grep -q '^sec   ' listing
TUMPA_PASSPHRASE=$(< passphrase) restore -bu "$fp" < clear > restored.sig
g --verify restored.sig clear
TUMPA_PASSPHRASE=$(< passphrase) restore -d public-message.gpg | cmp clear -
restore --export "$fp" | cmp public.pgp -

echo "Decrypt a mixed message using either recipient"
printf 'independent message password\n' > mixed-pass
g --passphrase-file mixed-pass --s2k-count 65536 -r "$fp" -ec < clear > mixed.gpg
"$tclig" --homedir "$tmp/no-keys" --batch --passphrase-file mixed-pass \
    -d mixed.gpg | cmp clear -
[[ ! -e $tmp/no-keys/keys.db ]]
cat mixed-pass mixed.gpg | "$tclig" --homedir "$tmp/no-keys" --batch \
    --passphrase-fd 0 -d | cmp clear -
[[ ! -e $tmp/no-keys/keys.db ]]
TUMPA_PASSPHRASE=$(< passphrase) t -d mixed.gpg | cmp clear -
t --list-only -d mixed.gpg 2> recipients
grep -q 'encrypted with a passphrase' recipients
grep -q 'public key is ' recipients
for message in mixed.gpg public-message.gpg; do
    if TUMPA_PASSPHRASE=$(< passphrase) t --passphrase-file passphrase -d "$message" > plaintext; then
        echo "Unexpected success using the key password as a message password" >&2
        exit 1
    fi
    [[ ! -s plaintext ]]
done

echo "Verify canonical text before converting line endings for output"
printf 'one\ntwo\n' > lines
g --s2k-count 65536 -tc < lines > text.gpg
t --passphrase-file passphrase -d text.gpg | cmp lines -
g --s2k-count 65536 --local-user "$fp" -tsc < lines > signed-text.gpg
t --passphrase-file passphrase --verify-decrypt -d signed-text.gpg \
    2> status | cmp lines -
grep -q '^\[GNUPG:\] GOODSIG ' status
printf 'one\r\ntwo\r\n' > crlf
g --s2k-count 65536 -c < crlf > binary.gpg
t --passphrase-file passphrase -d binary.gpg | cmp crlf -

echo "Sign with a local signing subkey while the primary is offline"
g --quick-add-key "$fp" ed25519 sign 1d
g --export-secret-subkeys "$fp" > signing-subkeys.pgp
"$tclig" --homedir "$tmp/signing" --import signing-subkeys.pgp
TUMPA_PASSPHRASE=$(< passphrase) "$tclig" --homedir "$tmp/signing" \
    -bu "$fp" < clear > subkey.sig
g --verify subkey.sig clear

echo "Compare file inspection and filtered listings for revoked identities"
g --quick-revoke-uid "$fp" 'Second user ID <second@example.invalid>'
g --export "$fp" > revoked-uid.pgp
t --show-keys revoked-uid.pgp > listing
grep -Fq '[ revoked] Second user ID' listing
t --import revoked-uid.pgp
for flag in -k -K; do
    t "$flag" '<second@example.invalid>' > listing
    grep -q '^uid:r:.*second@example.invalid' listing
done

echo "Keep a primary revocation even when it follows the last subkey"
# GnuPG prefixes the BEGIN line with a colon to prevent accidental import.
sed -n '/^:-----BEGIN PGP/,$p' "$GNUPGHOME/openpgp-revocs.d/$fp.rev" \
    | sed '1s/^://' > revoke.asc
g --dearmor < revoke.asc > revoke.pgp
cat revoked-uid.pgp revoke.pgp > bundle.pgp
g --import revoke.asc
g --export "$fp" > revoked.pgp
validity() {
    awk -F: '$1 == "pub" || $1 == "uid" || $1 == "sub" {print $1,$2}' | sort
}
g --with-colons --show-keys revoked.pgp | validity > expected
grep -q '^sub r$' expected
for input in bundle.pgp revoked.pgp; do
    t --show-keys --with-colons "$input" | validity > actual
    cmp expected actual
done
"$tclig" --homedir "$tmp/bundle" --import bundle.pgp
"$tclig" --homedir "$tmp/bundle" --export "$fp" \
    | g --with-colons --show-keys | validity > actual
cmp expected actual
t --import --status-fd 1 revoke.asc > status
grep -q "IMPORT_OK 4 $fp" status
t -K "$fp" > listing
grep -q '^sec:r:' listing
grep -q '^ssb:r:' listing
t --fingerprint "$fp" > listing
grep -q '^sub .*\[revoked\]' listing

echo "Report all primary capabilities for a multipurpose RSA key"
"$gpg" --batch --pinentry-mode loopback --passphrase-file passphrase \
    --quick-generate-key 'RSA User <rsa@example.invalid>' rsa2048 sign,encr 1d
g --export rsa@example.invalid > rsa.pgp
g --with-colons --show-keys rsa.pgp > listing
awk -F: '$1 == "pub" && $12 ~ /^esc/ {ok=1} END {exit !ok}' listing
t --show-keys rsa.pgp > listing
grep -Fq '[SCE]' listing
t --show-keys --with-colons rsa.pgp > listing
awk -F: '$1 == "pub" && $12 == "esc" {ok=1} END {exit !ok}' listing
t --import rsa.pgp
t --fingerprint rsa@example.invalid > listing
grep -Fq '[SCE]' listing

echo "Inspect a public-key message using GnuPG's default preferences"
# Some GnuPG versions select tag 20 here. Recipient inspection works
# independently of the public-key backend's support for that format.
"$gpg" --batch --recipient rsa@example.invalid --encrypt < clear > default.gpg
rsa_id=$(g --with-colons --show-keys rsa.pgp | awk -F: '$1 == "pub" {print $5}')
[[ -n $rsa_id ]]
t --list-only -d default.gpg 2> recipients
grep -Fq "public key is $rsa_id" recipients

echo "Read an interactive passphrase containing spaces and a percent sign"
cat > mock-pinentry <<'EOF'
#!/bin/sh
echo OK
while IFS= read -r command; do
    case "$command" in
        GETPIN)
            echo 'S PINENTRY_LAUNCHED 1'
            echo 'D  100%25 done '
            ;;
        BYE) exit 0 ;;
    esac
    echo OK
done
EOF
chmod 700 mock-pinentry
printf '%s\n' ' 100% done ' > passphrase
PINENTRY_PROGRAM="$tmp/mock-pinentry" "$tclig" -ac original
g --decrypt original.asc | cmp original -
[[ ! -e $TUMPA_KEYSTORE ]]
echo "GnuPG interoperability checks passed"
