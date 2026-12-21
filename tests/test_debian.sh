#!/bin/bash
# Run from the repository root after `just deb`. All package changes and
# key operations take place inside disposable containers.
set -euo pipefail

engine=${CONTAINER_ENGINE:-podman}
version=$(dpkg-parsechangelog --show-field Version)
arch=$(dpkg --print-architecture)
cli=$(realpath -e "../tumpa-cli_${version}_${arch}.deb")
tpass=$(realpath -e "../tpass_${version}_${arch}.deb")

for suite in trixie forky; do
    echo "Testing replacement and removal on Debian $suite"
    "$engine" run --rm -i \
        -v "$cli:/tmp/tumpa-cli.deb:ro" \
        -v "$tpass:/tmp/tpass.deb:ro" \
        "docker.io/library/debian:$suite" bash -s <<'TEST'
set -Eeuo pipefail
trap 'echo "Failed at line $LINENO: $BASH_COMMAND" >&2' ERR
export DEBIAN_FRONTEND=noninteractive
install_packages() {
    apt-get -yqq --no-install-recommends install "$@" >/dev/null
}
check_link() {
    test "$(readlink "/usr/bin/$1")" = "/etc/alternatives/$1"
    test "$(readlink -e "/usr/bin/$1")" = "/usr/bin/$2"
    test "$(readlink -e "/usr/share/man/man1/$1.1.gz")" = "/usr/share/man/man1/$2.1.gz"
}

apt-get -qq update
install_packages gnupg2 pass gpgv git
pass_deps=$(dpkg-query -W -f='${Depends}' pass)
export TUMPA_PASSPHRASE=packaging-test
gpg --batch --pinentry-mode loopback --passphrase "$TUMPA_PASSPHRASE" \
    --quick-generate-key 'Package test <test@example.org>' default default 1d
fp=$(gpg --list-keys --with-colons | awk -F: '/^fpr:/ {print $10; exit}')
gpg --batch --pinentry-mode loopback --passphrase "$TUMPA_PASSPHRASE" \
    --export-secret-keys "$fp" > "$HOME/test-key"
echo 'payload' > /tmp/data
gpg --batch --pinentry-mode loopback --passphrase "$TUMPA_PASSPHRASE" \
    --detach-sign /tmp/data
pass init "$fp"
echo original | pass insert -m before
gpgconf --kill all

# Installing only tumpa-cli must not register the pass alternative.
install_packages /tmp/tumpa-cli.deb
check_link gpg tclig
check_link gpg2 tclig
test ! -e /usr/bin/tpass
test ! -L /etc/alternatives/pass
gpgv --version | grep 'GnuPG'
test "$(dpkg-query -W -f='${Provides}' tumpa-cli)" = 'gpg, gpg2'
for unit in /usr/lib/systemd/user/tumpa-*.service; do
    test ! -x "$unit"
    grep -q '^ExecStart=/usr/bin/tcli ' "$unit"
    test ! -L "/etc/systemd/user/default.target.wants/${unit##*/}"
done
status=0
gpg --verify /tmp/data.sig /tmp/data > /tmp/status || status=$?
test "$status" = 2
grep -q '^\[GNUPG:\] NO_PUBKEY ' /tmp/status
tcli import "$HOME/test-key"
gpg --verify /tmp/data.sig /tmp/data </dev/null >/tmp/status
grep -q '^\[GNUPG:\] VALIDSIG ' /tmp/status
status=0
gpg2 --verify /tmp/data.sig - <<< altered >/tmp/status 2>/tmp/errors || status=$?
test "$status" = 1
grep -q '^\[GNUPG:\] BADSIG ' /tmp/status
gpg2 --list-secret-keys --with-colons | grep '^sec:'
if [[ "$pass_deps" == gpg,* ]]; then
    # Newer Debian pass depends on gpg; trixie's depends on all of gnupg.
    test "$(pass show before)" = original
fi

git init -q /tmp/repo
git -C /tmp/repo config user.name 'Package test'
git -C /tmp/repo config user.email test@example.org
git -C /tmp/repo config user.signingkey "$fp"
git -C /tmp/repo commit -q -S --allow-empty -m signed
git -C /tmp/repo verify-commit HEAD

install_packages /tmp/tpass.deb
check_link pass tpass
test "$(dpkg-query -W -f='${Provides}' tpass)" = pass
version=$(dpkg-query -W -f='${Version}' tumpa-cli)
dpkg-query -W -f='${Depends}\n' tpass | grep -F "tumpa-cli (= $version)"
test "$(pass show before)" = original
echo replacement | pass insert -m after
test "$(tpass show after)" = replacement
test "$(gpg -d "$HOME/.password-store/after.gpg")" = replacement

# Reconfiguration respects manual selections, including gpg2's link.
update-alternatives --install /usr/bin/gpg gpg /usr/bin/false 1 \
    --slave /usr/bin/gpg2 gpg2 /usr/bin/false
update-alternatives --set gpg /usr/bin/false
update-alternatives --install /usr/bin/pass pass /usr/bin/false 1
update-alternatives --set pass /usr/bin/false
dpkg -i /tmp/tumpa-cli.deb /tmp/tpass.deb
for name in gpg gpg2 pass; do
    test "$(readlink -e "/usr/bin/$name")" = /usr/bin/false
done
update-alternatives --auto gpg
check_link gpg tclig
check_link gpg2 tclig
update-alternatives --remove gpg /usr/bin/false
update-alternatives --auto pass
check_link pass tpass
apt-get -yqq purge tpass >/dev/null
test "$(readlink -e /usr/bin/pass)" = /usr/bin/false
update-alternatives --remove pass /usr/bin/false
check_link gpg tclig
apt-get -yqq purge tumpa-cli >/dev/null
for name in gpg gpg2 pass; do
    test ! -L "/usr/bin/$name"
    test ! -L "/etc/alternatives/$name"
    test ! -L "/usr/share/man/man1/$name.1.gz"
done

# A clean install of both packages and a switch back to Debian's originals.
install_packages /tmp/tumpa-cli.deb /tmp/tpass.deb
check_link gpg tclig
check_link gpg2 tclig
check_link pass tpass
test "$(pass show after)" = replacement
install_packages gpg gnupg2 pass
test "$(readlink -e /usr/bin/gpg2)" = /usr/bin/gpg
dpkg-query -S /usr/bin/pass | grep '^pass:'
test ! -e /usr/bin/tclig
test ! -e /usr/bin/tpass
gpg --list-keys "$fp"
test "$(gpg --batch --pinentry-mode loopback --passphrase "$TUMPA_PASSPHRASE" \
    -d "$HOME/.password-store/after.gpg")" = replacement
apt-get check
TEST
    echo "Debian $suite: installation, alternatives and rollback passed"
done
