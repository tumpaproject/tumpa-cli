# Debian packages

| Package | Binaries | System commands managed by `update-alternatives` |
| --- | --- | --- |
| `tumpa-cli` | `tcli`, `tclig` | `gpg` and `gpg2` run `tclig` |
| `tpass` | `tpass` | `pass` runs `tpass` |

`tpass` requires the same version of `tumpa-cli`. You can install
`tumpa-cli` on its own. Both packages install manual pages and shell
completions for their native commands.

**Review APT's removal list before installing.** Debian's `gpg`, `gnupg2`
and `pass` packages own the command paths directly. APT removes the
conflicting packages before Tumpa registers its alternatives. Programs
requiring a specific `gpg` version, including the `gnupg` suite and
`gpg-wks-client`, can be removed too. The packages leave `gpgv` and
`gpg-agent` alone.

On Debian 13 (trixie), `pass` depends on `gnupg`, so replacing `gpg`
also removes Debian's `pass`. Install both Tumpa packages to keep the
`pass` command. On forky, Debian's `pass` depends on `gpg` and can use
`tclig` with just `tumpa-cli` installed.

## Build

From a checkout, install the build tools:

```sh
sudo apt install build-essential debhelper just cmake pkgconf \
    libpcsclite-dev ca-certificates
```

Use Rust and Cargo 1.89 or newer. On trixie, `rustc-web` and `cargo-web`
provide a recent toolchain. On forky, `rustc` and `cargo` suffice. The
Debian `rustup` package with a current stable toolchain also works.

```sh
just deb
```

This fetches the locked crates for the host, then runs a binary-only,
unsigned `dpkg-buildpackage` build. The build and tests run offline with
the default Cargo features. The `.deb` files land in the parent directory.
Keep the upstream version in `debian/changelog` in sync with `Cargo.toml`.

## Check compatibility before switching

`tclig` implements a subset of GnuPG's command line. On Debian, the
original `/usr/bin/gpg2` is a link to `/usr/bin/gpg`. GnuPG 2.4.7 and
2.4.9 advertise the same 429 long and 20 short option names, including
aliases and excluding section headings. `tclig` 0.6.5 accepts 33 of
the long names and 10 of the short ones. Check the actual commands
used by your applications, including any that use GPGME.

- Use `tcli import`, `tcli export`, `tcli list` and `tcli card status`
  for key management. `tclig` lacks `--import`, `--export`,
  `--fingerprint`, `--generate-key` and `--card-status`.
- The missing short options are `-F`, `-K`, `-N`, `-R`, `-c`, `-f`,
  `-i`, `-k`, `-n` and `-z`. For `-k` and `-K`, `tclig` accepts
  `--list-keys` and `--list-secret-keys`, respectively.
- Other gaps include `--dearmor`, `--symmetric`, `--homedir`, `--keyring`,
  `--trust-model`, `--pinentry-mode` and `--passphrase-fd`.
- Some options are accepted for compatibility and ignored, including
  `--batch`, `--status-fd`, `--compress-algo` and `--trusted-key`.
  Key listings always use colon format. Signing requires `-u` or
  `--default-key`, reads stdin and writes stdout. Use `tcli sign` for
  named input and output files.
- Detached verification accepts `--verify SIGNATURE FILE` or
  `--verify SIGNATURE -` for stdin. Omitting the data file also reads
  stdin. Check the exit status: 0 for a valid signature, 1 for a bad
  signature and 2 for an unknown signer.

To print every missing name, run this while GnuPG is still installed.
Omit `/usr/bin/gpg2` if the `gnupg2` package is absent.

```sh
bin=target/debian-build/release
python3 tests/compare_gpg_options.py "$bin/tclig" \
    /usr/bin/gpg /usr/bin/gpg2
```

If you need the full GnuPG interface, use the [Cargo installation](../README.md#from-source)
and select `tclig` in individual programs.

## Locate the packages

After `just deb`, run these commands from the checkout:

```sh
version=$(dpkg-parsechangelog --show-field Version)
arch=$(dpkg --print-architecture)
cli="../tumpa-cli_${version}_${arch}.deb"
passwords="../tpass_${version}_${arch}.deb"
bin=target/debian-build/release
```

If you already have the `.deb` files, set `cli` and `passwords` to
their paths, including `./` for files in the current directory. You can
extract `tcli` for migration while GnuPG is still installed. It requires
`libpcsclite1`.

```sh
work=$(mktemp -d)
dpkg-deb -x "$cli" "$work"
bin="$work/usr/bin"
```

## Migrate keys

The packages leave `~/.gnupg` and `~/.password-store` untouched.
Tumpa uses `~/.tumpa/keys.db`. Import the keys you need **before**
replacing GnuPG. Each user has a separate keystore.

**Check the full fingerprint before importing a key.** `tclig` reports
`TRUST_FULLY` to Git for valid signatures from keys in its keystore.
It does not consult GnuPG's trust database. Set `fingerprint` to the
verified fingerprint of one key and run:

```sh
/usr/bin/gpg --export "${fingerprint:?set fingerprint}" | \
    "$bin/tcli" import -
"$bin/tcli" list
```

For a smart card, import the public key and use `tcli card link`.
For a software secret key, pipe it directly into Tumpa:

```sh
/usr/bin/gpg --export-secret-keys "${fingerprint:?set fingerprint}" | \
    "$bin/tcli" import -
"$bin/tcli" list
```

## Install

Read the simulation output before running the corresponding `sudo`
command. For just `tumpa-cli`:

```sh
apt-get -s install "$cli"
sudo apt install "$cli"
```

To replace `pass` as well, give APT both local files in the same transaction:

```sh
apt-get -s install "$cli" "$passwords"
sudo apt install "$cli" "$passwords"
```

`gpg2` follows the `gpg` selection. Both alternative groups use priority
50 and respect manual selections. Check for aliases or user-local
commands earlier in `PATH` if the selected program doesn't run.

```sh
update-alternatives --display gpg
update-alternatives --display pass
type -a gpg gpg2 pass
```

The [systemd user units](../contrib/systemd/README.md) already point to
`/usr/bin/tcli`. To start the optional combined agent:

```sh
systemctl --user enable --now tumpa-agent.service
```

## Switch back

Removing Tumpa unregisters its alternatives. To restore Debian's
original commands, reinstall their packages and any other packages
removed in the initial transaction. APT records those in
`/var/log/apt/history.log`.

```sh
sudo apt install gpg gnupg2 pass
```

## Test the packages

After `just deb`, run `just test-deb` with Podman, or
`CONTAINER_ENGINE=docker just test-deb` with Docker. The test installs
the packages in disposable trixie and forky containers with a temporary
key and password store. It checks Git signing and verification, password
access, manual selections, reinstallation, removal and switching back.
