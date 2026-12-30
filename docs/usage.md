# Usage Guide

This guide covers installation, setup, and day-to-day usage of `tcli`
for git signing, password management with `pass`, SSH authentication,
and direct encryption/decryption.

## Table of contents

- [Installation](#installation)
  - [Shell completions](#shell-completions)
- [Getting started](#getting-started)
- [Key management](#key-management)
- [Git signing](#git-signing)
- [Password store (pass)](#password-store-pass)
- [SOPS](#sops)
- [tpass — native password store](#tpass--native-password-store)
- [Encryption and decryption](#encryption-and-decryption)
- [Signing and verifying with `tcli`](#signing-and-verifying-with-tcli)
- [Agent (passphrase cache + SSH)](#agent-passphrase-cache--ssh)
- [PIV keys and SSH agent forwarding](ssh-piv.md)
- [Hardware OpenPGP cards](#hardware-openpgp-cards)
- [Passphrase handling](#passphrase-handling)
- [Environment variables](#environment-variables)
- [Troubleshooting](#troubleshooting)

---

## Installation

### Debian packages

The [Debian guide](debian.md) covers the system-wide `gpg` and `gpg2`
replacement and the separate `tpass` package for `pass`. Read it before
installing to check APT removals and transfer your keys.

### From crates.io

```
cargo install tumpa-cli
```


Three binaries are installed to `~/.cargo/bin/`:

- **`tcli`** -- human-facing key management and SSH agent: import, export,
  search, fetch, describe, list, delete, card status, agent daemons
- **`tclig`** -- GnuPG drop-in for programs that invoke `gpg` (git signing,
  `pass`, anything with a `gpg.program` hook)
- **`tpass`** -- drop-in replacement for [password-store](https://www.passwordstore.org/)
  (`pass`), calling the tumpa keystore directly without GPG

All 3 try hardware OpenPGP cards first, then fall back to software keys
stored in `~/.tumpa/keys.db`.


Make sure `~/.cargo/bin/` is in your `PATH`.


### Homebrew

```
brew tap tumpaproject/tumpa-cli
brew install tumpa-cli
```


### From source

```
git clone https://github.com/tumpaproject/tumpa-cli
cd tumpa-cli
cargo build --release
cp target/release/tcli target/release/tpass ~/.local/bin/
```

### System dependencies

`tcli` uses PC/SC for hardware OpenPGP card communication. If you
don't use cards, you can skip this, but the build still requires the
development headers.

**Debian / Ubuntu:**

```
sudo apt install pkg-config libpcsclite-dev pcscd
sudo systemctl enable --now pcscd.socket
```

**Fedora / RHEL:**

```
sudo dnf install pkg-config pcsc-lite-devel pcsc-lite
sudo systemctl enable --now pcscd.socket
```

**Arch Linux:**

```
sudo pacman -S pkg-config pcsclite ccid
sudo systemctl enable --now pcscd.socket
```

**macOS:**

No extra packages needed for PC/SC — the CryptoTokenKit framework
is built in. The `tumpa-cli` Homebrew formula does pull in two
runtime helpers automatically:

- `pinentry-mac` — Cocoa pinentry binary, used by the agent to
  display passphrase / PIN dialogs.
- `terminal-notifier` — used to post smartcard touch-confirmation
  banners under Tumpa's own bundle identity (so users see "Tumpa
  CLI is asking you to touch your card", not "Terminal is asking
  ..." which appeared when we used `osascript` previously).
  Without it the banners are silently skipped; the underlying
  signing / decryption call still works.

### Linux desktop notifications

On Linux, smartcard touch-confirmation banners are posted directly to
D-Bus `org.freedesktop.Notifications` via the `notify-rust` crate — no
extra package install. Any standards-compliant notification daemon
(gnome-shell, KDE / Plasma, Dunst, mako, xfce4-notifyd) will display
them. Banners show `app_name = tumpa-cli`, so daemon-side filter rules
can target that string if you want to mute or restyle them.

The path is best-effort and **fail-open**: on a headless server, in a
container, or over an SSH session with no notification daemon, the
banner call returns an error, a `warn!` line is emitted, and the card
operation proceeds normally. There is no separate "server build" — the
same binary works in both environments.

### Shell completions

Generate completions for your shell and source them:

```bash
# Bash
tcli completions bash > ~/.local/share/bash-completion/completions/tcli
tpass --completions bash > ~/.local/share/bash-completion/completions/tpass

# Zsh (add ~/.zfunc to your fpath in .zshrc first)
tcli completions zsh > ~/.zfunc/_tcli
tpass --completions zsh > ~/.zfunc/_tpass

# Fish
tcli completions fish > ~/.config/fish/completions/tcli.fish
tpass --completions fish > ~/.config/fish/completions/tpass.fish
```

Supported shells: `bash`, `zsh`, `fish`, `elvish`, `powershell`.

---

## Getting started

The first step after installation is importing your OpenPGP key. The
keystore directory (`~/.tumpa/`) and database file (`keys.db`) are
created automatically on first use — no manual setup needed.

### Import your public/secret key

```
tcli import my-secret-key.asc
```

This imports both the secret key material and the public certificate.
If `~/.tumpa/keys.db` doesn't exist yet, it is created automatically.

### Migrate from GnuPG

If your keys already live in GnuPG, feed `gpg --export` (or
`gpg --export-secret-keys`) straight into `tcli import`. The
stream can contain many keys concatenated — every key is imported
or merged:

```
tcli import <(gpg --export)                # all public keys
tcli import <(gpg --export-secret-keys)    # public + secret material
gpg --export | tcli import -               # same via a pipe
gpg --export | tcli import                 # no path = read stdin
```

The process-substitution form (`<(...)`) works because bash exposes
the pipe as `/dev/fd/N`, which `tcli` reads like any other file.
Each key inside the stream runs through the same merge-on-duplicate
flow as a single-file import — re-running the command later picks
up renewed expiries and new certifications instead of duplicating.

### Verify the import

```
$ tcli list
sec A85FF376759C994A8A1168D8D8219C8C43F6C5E1 Alice <alice@example.com>
```

Lines starting with `sec` indicate keys you own (have the secret key
for). The 40-character hex string is the fingerprint — you'll use it
for git signing, `pass init`, and encryption.

### Import contacts' public keys

```
tcli import colleague-pubkey.asc
tcli fetch colleague@example.com       # or fetch via WKD
```

These are stored as public-only certificates (shown as `pub` in
`tcli list`) and used as encryption recipients.

### Next steps

With your key imported, set up the workflows you need:

- [Git signing](#git-signing) — sign commits and tags
- [tpass](#tpass--native-password-store) — manage passwords
- [Agent](#agent-passphrase-cache--ssh) — cache passphrases and SSH auth

On Linux, consider installing the ready-made systemd **user** units
from [`contrib/systemd/`](../contrib/systemd/) once you start using
the agent — they start it at login and restart on crash. The
[Starting the agent automatically](#starting-the-agent-automatically)
section has the one-liner.

---

## Key management

`tcli` reads keys from the [tumpa](https://github.com/tumpaproject/tumpa)
keystore at `~/.tumpa/keys.db`. Keys can be managed from the command
line or through the tumpa desktop application.

### Importing keys

```
tcli import mykey.asc
tcli import /path/to/keys/ --recursive
tcli import <(gpg --export)                # process substitution
gpg --export | tcli import -               # stdin (explicit)
gpg --export | tcli import                 # stdin (implicit)
```

Accepts armored and binary OpenPGP files. For directories, imports all
`.asc`, `.gpg`, `.pub`, `.key`, `.pgp` files.

A path of `-` (or no paths at all) reads a keyring from stdin. Any
input — file, directory entry, process substitution, or stdin — may
contain **multiple keys concatenated**, the shape `gpg --export`
produces. Both `tcli import` and `tclig --import` process the other
files after an input fails, then exit with a nonzero status. Successfully
imported keys remain in the keystore. `tclig` accepts files and stdin;
use `tcli` for directory imports.

Import checks the self-signatures that bind user IDs, attributes and
subkeys to the primary key. A failed binding check rejects that
certificate before it can modify an existing entry. Third-party
certifications are preserved. Verify the fingerprint independently
before relying on a key's claimed identity.

Both commands verify primary key revocations, including a revocation
appended after the last subkey of a binary certificate. You can also
import a standalone revocation if the matching key is already stored.
Only the primary key's own revocation signature is supported.

GnuPG adds a safety prefix to its automatic `.rev` backup. If you
intend to revoke that key, work on a copy and remove the leading
colon from the `:-----BEGIN PGP PUBLIC KEY BLOCK-----` line before
importing it. If a previous import lost a revocation, reimport the
original revoked certificate or the revocation itself.

```sh
tclig --import alice.asc bob.gpg
gpg --export | tclig --import
tclig --quiet --status-fd 1 --import alice.asc
```

Use the real GnuPG executable for `gpg --export` if you have installed
`tclig` under the name `gpg`. `tclig` sends diagnostics to stderr and
leaves stdout free by default. `--status-fd` enables records such as
`IMPORT_OK` and `IMPORT_RES` for scripts. Check the exit status too:
an import can report success for one key and fail on another input.
When a command writes key data or plaintext to stdout, use a separate
descriptor for status records.

Both commands merge new data into an existing certificate. This
picks up renewed expiry dates, new third-party certifications, updated
subkey bindings, and new user IDs. If the imported data is identical to
what's already stored, the key is reported as "Unchanged".

A backup from `gpg --export-secret-subkeys` can decrypt messages
addressed to an included decryption subkey. Import a matching full
backup to restore the missing primary. Importing the partial backup
again preserves the restored secret material.

```
$ tcli import updated_key.asc
Updated A85FF376759C994A... (Alice <alice@example.com>) — merged new key data
```

See [ADR 0006](adr/0006-import-from-gpg-and-stdin.md) for multi-key
and stdin support and [ADR 0012](adr/0012-gnupg-compatibility.md)
for revocations and secret key restoration.

### Fetching keys via WKD

```
tcli fetch user@example.com
tcli fetch user@example.com --dry-run   # preview without importing
```

Looks up the key via Web Key Directory (WKD) and prompts to import.
With `--dry-run`, shows detailed key info without importing.

If the key already exists in the keystore, `tcli` offers to merge
updates from the WKD response. This is how you refresh a contact's
key after they renew their expiry or add new subkeys.

### Key information

Use `tcli describe` or its alias `tcli desc` with a fingerprint, key ID, or key file.

```
tcli describe <FINGERPRINT>
tcli desc <KEY_ID>
```

Shows algorithm, capabilities, UIDs (primary first), subkeys with
full fingerprints, creation and expiry timestamps.

### Inspecting a key file before importing

Use `tclig --show-keys` to inspect one or more files or a keyring on
stdin without opening a keystore. A standalone revocation needs its
certificate for inspection.

```sh
tclig --show-keys alice.asc bob.gpg
gpg --export | tclig --show-keys --with-colons
```

For the detailed `tcli` view, use `describe`.

```
tcli describe mykey.asc
tcli describe /path/to/key.pub
```

Renders the same detail view as a keystore lookup, but reads directly from a
key file (armored or binary, public or secret) instead of the
keystore. Nothing is imported or written — useful for reviewing a
cert someone sent you before deciding to trust it.

The first line's leading marker is `sec` for a file that carries
secret key material, `pub` otherwise. Missing or unparseable files
return a non-zero exit code with a clear error.

### Searching keys

```
tcli search "Kushal"                    # search by name (substring)
tcli search user@example.com --email    # search by email (exact)
```

### Exporting keys

```
tcli export <FINGERPRINT>                # armored to stdout
tcli export <FINGERPRINT> -o key.asc     # armored to file
tcli export <FINGERPRINT> --binary -o key.gpg  # binary format
```

Both export commands strip secret primary keys and secret subkeys.
`tclig --export` writes binary public certificates to stdout by default.
Omit selectors to export all keys. Multiple selectors select the union
of matches, with each certificate exported once. Use a fingerprint for
an unambiguous selection; a name or email can match multiple user IDs.
Use `<alice@example.com>` to match an exact mailbox and `=NAME` for
an exact user ID. Short and long key IDs, subkey fingerprints, and
grouped fingerprints copied from `--fingerprint` also work.

By default a subkey match exports its entire certificate. Append `!`
to a subkey fingerprint to include just that subkey with its primary
key and user IDs. Append `!` to the primary fingerprint to omit all
subkeys. Quote selectors containing `!`, `<`, or `>` in your shell.

```sh
tclig --export > public.gpg
tclig --armor --export alice@example.com bob@example.com > keys.asc
tclig --export -o alice.gpg alice@example.com
```

With no matches, `tclig --export` warns and returns success with no
key data, as GnuPG does. Check for nonempty output or inspect
`EXPORT_RES` with `--status-fd` if at least one key is required.

### Removing ASCII armor

```sh
tclig --dearmor keys.asc
tclig --dearmor -o keys.gpg keys.asc
tclig --dearmor < keys.asc > public.gpg
```

The first command writes `keys.asc.gpg`. Use `-o -` for stdout with
a named input. `--dearmor` decodes the original packet bytes, including
any secret material in the input. It checks armor footers and any
supplied checksum before writing. It does not access the keystore.
For `tclig --dearmor` and `tclig --export`, use `--yes` to replace
an existing `-o` file.

### Deleting keys

```
tcli delete <FINGERPRINT>       # prompts for confirmation
tcli delete <FINGERPRINT> -f    # force, no prompt
```

### Listing keys

```
$ tcli list
pub A85FF376759C994A8A1168D8D8219C8C43F6C5E1 Kushal Das <kushal@fedoraproject.org>
sec 5794A58891584E513386AA6EF2F491FA8C62645C Fire Cat <cat@cat.se>
```

Lines starting with `sec` are keys you own (have the secret key for).
Lines starting with `pub` are other people's public keys.

### GnuPG-compatible listing

For scripts that parse GnuPG's colon-delimited output, use `tclig`
(the GPG drop-in binary — `tcli` is the human-facing UI and only
emits the condensed `sec/pub fingerprint uid` format):

```
tclig --list-keys --with-colons
tclig --list-keys --with-colons <FINGERPRINT>
tclig --list-secret-keys --with-colons
```

Colon listings include `fpr` immediately after each `pub`, `sec`,
`sub`, and `ssb` record. Field 10 of `fpr` contains the full fingerprint.
Key records include the key size and OpenPGP algorithm number in fields
3 and 4. In `uid` records, `\x3a` represents a colon and `\x5c`
represents a backslash. Revoked identities remain visible. Field 2
contains `r` for a revoked record, including every identity and
subkey of a revoked primary. Field 12 of a primary record lists its
signed key capabilities. Local availability of the corresponding
secret key is a separate matter.

For a human-readable listing, use `--fingerprint`. Repeat it to show
subkey fingerprints as well:

```sh
tclig --fingerprint alice@example.com
tclig --fingerprint --fingerprint
tclig -K --with-colons --fingerprint
```

`-k` and `-K` are aliases for `--list-keys` and `--list-secret-keys`.
Both retain `tclig`'s colon output by default. A filtered listing with
no matches exits with status 2.

In a stored secret-key listing, field 15 of each `sec` and `ssb` record
is `+` for local secret material or `#` when it is unavailable locally.
For example, after importing a GnuPG subkey-only backup, `tclig -K
--fingerprint` shows `sec#` for the offline primary and `ssb` for a local
subkey. Importing the full backup restores the primary.

### Using a different keystore

```
tcli --keystore /path/to/other/keys.db list
```

Or set the environment variable:

```
export TUMPA_KEYSTORE=/path/to/other/keys.db
```

`tclig --homedir DIR` selects `DIR/keys.db` and bypasses the default
agent for that invocation. Use a dedicated private directory. On Unix,
Tumpa creates it with mode `0700` and the database with mode `0600`.
Opening an existing keystore can tighten the permissions of its
directory and database, so avoid shared directories.

```sh
tclig --homedir ./isolated --import keys.asc
tclig --homedir ./isolated --fingerprint
```

`--homedir` and `--keystore` are mutually exclusive. Either takes
precedence over `TUMPA_KEYSTORE`, then `TUMPA_DIR/keys.db`, then
`~/.tumpa/keys.db`. `GNUPGHOME`, GnuPG configuration, trust databases,
and GnuPG keyring files are independent of this Tumpa database.

---

## Git signing

### One-time setup

Tell git to use `tclig` instead of `gpg`. `tclig` is the GPG drop-in
binary; the human-facing `tcli` does not accept `gpg` flags.

```
git config --global gpg.program tclig
```

Set your signing key (use the fingerprint from `tcli list`):

```
git config --global user.signingkey <FINGERPRINT>
```

Enable automatic commit signing:

```
git config --global commit.gpgsign true
```

### Signing commits

With `commit.gpgsign = true`, every commit is signed automatically:

```
git commit -m "my change"
```

To sign a single commit without the global setting:

```
git commit -S -m "signed commit"
```

### Signing tags

```
git tag -s -m "release v1.0" v1.0
```

### Verifying

```
git verify-commit HEAD
git verify-tag v1.0
git log --show-signature
```

The `%G?` format shows `G` for commits with a valid, trusted signature:

```
git log --pretty="format:%H %G?"
```

### How it works

`tclig` tries a matching OpenPGP card first. A rejected PIN stops
signing. If the card is unavailable or a card operation fails, software
signing is possible only when the selected signing key has local secret
material. A software signing subkey can work with an offline primary.
A card-only signer never prompts for a software passphrase.

For verification, `tclig` looks up the signer's key in the keystore
by fingerprint or key ID extracted from the signature. A valid signature
from a key in that store gives Git `TRUST_FULLY`. Check key fingerprints
before importing them; GnuPG's trust database is separate.

### bump-tag compatibility

[multiverse/bump-tag](https://github.com/SUNET/multiverse) works
without any changes. `tclig` produces the `[GNUPG:]` status lines
that git and bump-tag expect: `SIG_CREATED`, `GOODSIG`, `VALIDSIG`,
and `TRUST_FULLY`.

---

## Password store (pass)

[pass](https://www.passwordstore.org/) is the standard Unix password
manager. It calls `gpg` for all encryption and decryption. `tclig`
(the GPG drop-in binary) can replace `gpg` for `pass`.

### Setup

`pass` looks for `gpg2` (or `gpg`) in your `PATH`. The `tumpa-cli`
[Debian package](debian.md) already registers both commands. For a
Cargo installation, create a symlink:

```
mkdir -p ~/bin
ln -s $(which tclig) ~/bin/gpg2
```

Add to your shell profile (`~/.bashrc`, `~/.zshrc`, etc.):

```bash
export PATH="$HOME/bin:$PATH"
```

Alternatively, use an alias (works for interactive use but not all
scripts):

```bash
alias gpg2=tclig
```

### Initializing the store

```
pass init <FINGERPRINT>
```

This creates `~/.password-store/` with a `.gpg-id` file containing
your key fingerprint. All passwords will be encrypted to this key.

For multiple recipients (e.g., a team):

```
pass init <FP1> <FP2> <FP3>
```

### Storing passwords

```
pass insert email/work
```

This prompts for the password (typed twice for confirmation). For
non-interactive or multiline input:

```
echo "mypassword" | pass insert -m email/work
```

### Retrieving passwords

```
pass email/work
```

Prints the decrypted password to stdout. `tclig` automatically finds
the right secret key and prompts for the passphrase via pinentry.

### Generating passwords

```
pass generate sites/github 20
```

Generates a 20-character random password, encrypts it, and displays it.

Without symbols:

```
pass generate -n sites/github 20
```

### Editing

```
pass edit email/work
```

Decrypts to a temp file, opens your `$EDITOR`, then reencrypts on save.

### Other operations

```
pass ls                   # tree view of all entries
pass find github          # search entry names
pass grep admin           # search entry contents
pass rm email/old         # delete an entry
pass mv email/old email/new  # rename
pass cp email/work email/backup  # copy
```

### Reencryption

When you change the keys in `.gpg-id` (via `pass init` with different
fingerprints), `pass` reencrypts all passwords to the new set of keys.
`tclig` supports the `--decrypt --list-only` and `--list-keys --with-colons`
commands that `pass` uses to detect which files need reencryption.

### Browser extensions

Browser extensions that speak to `pass` (via a native messaging host)
work against the `gpg2 -> tclig` symlink, too:

- **[PassFF](https://github.com/passff/passff)** — invokes gpg with
  `--debug`. `tclig` accepts and ignores this flag.
- **[Browserpass](https://github.com/browserpass/browserpass-extension)**
  — its native host (`browserpass-native`) reads the `.gpg` file
  itself and pipes the ciphertext to `gpg -d -`. `tclig` treats `-`
  as stdin, matching gpg's convention.

No configuration beyond the standard `gpg2 -> tclig` symlink is
needed for either extension.

---

## SOPS

Use `tclig` as SOPS' PGP backend by setting `SOPS_GPG_EXEC`:

```bash
export SOPS_GPG_EXEC="$(command -v tclig)"
```

SOPS can then decrypt files encrypted to a secret key in the Tumpa
keystore:

```bash
sops --decrypt secrets.yaml
```

`tclig` accepts SOPS' GnuPG compatibility flags and streams encrypted
and decrypted data over stdin/stdout.

---

## tpass — native password store

`tpass` is a drop-in replacement for `pass` (password-store) that calls
the tumpa keystore directly instead of shelling out to GPG. It supports
every `pass` command with identical flags, file formats, and environment
variables. Stores created by `tpass` are fully interchangeable with
`pass` (and vice versa).

### Installation

`tpass` is built alongside `tcli`:

```
cargo install tumpa-cli
```

This installs both `tcli` and `tpass` to `~/.cargo/bin/`.

### Initializing the store

```
tpass init <FINGERPRINT>
```

For multiple recipients:

```
tpass init <FP1> <FP2> <FP3>
```

Initialize a subfolder with different keys:

```
tpass init -p work <WORK_FP>
```

### Storing and retrieving passwords

```
# Insert (prompted, typed twice for confirmation)
tpass insert email/work

# Insert from stdin (multiline)
echo "mypassword" | tpass insert -m email/work

# Insert with echo (single line, visible)
tpass insert -e email/work

# Show a password
tpass show email/work

# Copy to clipboard (auto-clears after 45 seconds)
tpass show -c email/work

# Copy a specific line to clipboard
tpass show -c2 email/work

# Show as QR code
tpass show -q email/work
```

### Generating passwords

```
# Generate a 20-character password with symbols
tpass generate sites/github 20

# Without symbols (alphanumeric only)
tpass generate -n sites/github 20

# Copy generated password to clipboard
tpass generate -c sites/github 20

# Replace only the first line of an existing entry
tpass generate -i sites/github 20
```

### Listing and searching

```
# List all entries (tree view)
tpass ls

# List a subfolder
tpass ls email

# Search entry names
tpass find github

# Search decrypted contents
tpass grep admin
```

### Editing

```
tpass edit email/work
```

Decrypts to a secure temp file (`/dev/shm` if available), opens
`$EDITOR`, and reencrypts on save. The temp file is overwritten with
zeros before deletion.

### Moving, copying, removing

```
tpass mv email/old email/new
tpass cp email/work email/backup
tpass rm email/old
tpass rm -r email            # recursive
```

### Git integration

```
# Initialize git tracking
tpass git init

# All changes are auto-committed (insert, generate, edit, rm, mv, cp)

# Run any git command on the store
tpass git log
tpass git push
```

Git selects the commit signer independently of the encryption recipients
in `.gpg-id`. To use a different key in the store, replace `FINGERPRINT`
with its fingerprint from `tcli list`:

```sh
tpass git config --local user.signingkey FINGERPRINT
```

If signing fails, run `tpass git status --short`. The encrypted edit
may already be staged. After fixing the [signing error](#git-says-failed-to-sign-the-data),
review the staged files before running `tpass git commit -S`.

### Reencryption

When you change the keys with `tpass init`, all passwords under that
path are reencrypted to the new set of keys:

```
# Change keys for the entire store
tpass init <NEW_FP>

# Change keys for a subfolder only
tpass init -p team <FP1> <FP2>
```

### Clipboard

Clipboard support works on:

- **Wayland** — uses `wl-copy` / `wl-paste`
- **X11** — uses `xclip`
- **macOS** — uses `pbcopy` / `pbpaste`

After `PASSWORD_STORE_CLIP_TIME` seconds (default: 45), `tpass` restores
the previous clipboard content, but only if the clipboard still contains
the copied password. If that content was already the same password, the
clipboard is cleared instead. Anything you copied in the meantime is kept.
Copying another password first ends the previous countdown, so the
content from before the first copy is restored in the end. The
password is passed to the background process over a pipe, so it does not
appear in process listings.

`tpass` prepares the background process before copying the password. If it
cannot start the countdown after copying, `tpass` reports an error and tries
to remove the password from the active clipboard immediately. If the error
says that the password may still be on the clipboard, clear it manually.
If clipboard history is enabled, clear that history after a copy or timer error too.

### Extensions

`tpass` supports `pass` extensions. Place executable `.bash` scripts in
`~/.password-store/.extensions/` and enable them:

```
export PASSWORD_STORE_ENABLE_EXTENSIONS=true
```

Then run:

```
tpass myextension arg1 arg2
```

### Environment variables

`tpass` respects all `pass` environment variables:

| Variable | Purpose | Default |
|---|---|---|
| `PASSWORD_STORE_DIR` | Store directory | `~/.password-store` |
| `PASSWORD_STORE_KEY` | Override encryption key(s) | from `.gpg-id` |
| `PASSWORD_STORE_CLIP_TIME` | Clipboard clear timeout (seconds) | `45` |
| `PASSWORD_STORE_UMASK` | File creation mask | `077` |
| `PASSWORD_STORE_GENERATED_LENGTH` | Default password length | `25` |
| `PASSWORD_STORE_CHARACTER_SET` | Characters for generation | `[:punct:][:alnum:]` |
| `PASSWORD_STORE_CHARACTER_SET_NO_SYMBOLS` | Alphanumeric charset | `[:alnum:]` |
| `PASSWORD_STORE_X_SELECTION` | X11 clipboard selection | `clipboard` |
| `PASSWORD_STORE_ENABLE_EXTENSIONS` | Enable user extensions | (disabled) |
| `PASSWORD_STORE_EXTENSIONS_DIR` | Extensions directory | `$PREFIX/.extensions` |
| `PASSWORD_STORE_SIGNING_KEY` | GPG fingerprint(s) for `.gpg-id` signing | (disabled) |
| `EDITOR` | Editor for `tpass edit` | `vi` |

Plus the tumpa-specific variables (`TUMPA_KEYSTORE`, `TUMPA_PASSPHRASE`,
`PINENTRY_PROGRAM`) documented in the [Environment variables](#environment-variables)
section above.

### Differences from pass

`tpass` is fully compatible with `pass`, with these differences:

- **No GPG dependency** — `tpass` calls the tumpa keystore directly.
  No need to symlink `tclig` as `gpg2` or configure `gpg.program`.
- **Faster** — no process spawning overhead for GPG on each operation.
- **Single binary** — `tpass` handles everything; no shell script.
- **GPG groups not supported** — `pass` can expand GPG groups from
  `gpg.conf`. `tpass` treats all `.gpg-id` entries as literal key
  identifiers. Use full fingerprints instead.

### Migrating from pass

If you already have a password store set up with `pass` and `tclig` as
the GPG backend, switching to `tpass` requires no migration. Just use
`tpass` instead of `pass` — the store format is identical:

```
# Before
pass show email/work

# After
tpass show email/work
```

Both commands read the same `~/.password-store/` directory and the same
`~/.tumpa/keys.db` keystore.

---

## Encryption and decryption

There are two ways to encrypt and decrypt from the shell:

- **`tcli encrypt` / `tcli decrypt`** — the human-facing verbs. Armored
  output by default, a derived sibling output path, and readable
  status messages. Use these interactively.
- **`tclig -e` / `tclig -d`** — the GPG drop-in. Same flags `gpg`
  accepts; binary output by default. Use these in scripts and from
  programs that already speak `gpg`.

See [ADR 0010](adr/0010-tcli-encrypt-decrypt-subcommands.md) for the
split rationale.

### Encrypting and decrypting with `tcli`

Encrypt a file to a recipient (default output is `<FILE>.asc`,
ASCII-armored):

```
tcli encrypt document.txt -r <FINGERPRINT>
# wrote document.txt.asc
```

Multiple recipients (any of them can decrypt), binary output, or a
custom destination:

```
tcli encrypt data.txt -r <FP1> -r <FP2> -r <FP3>
tcli encrypt document.txt -r <FP> --binary           # writes document.txt.gpg
tcli encrypt document.txt -r <FP> -o shared.asc
echo "secret" | tcli encrypt - -r <FP> -o secret.asc # stdin needs -o
```

Sign and encrypt in one message (card-first signing, software
fallback):

```
tcli encrypt document.txt -r <RECIPIENT_FP> --sign-with <YOUR_FP>
```

Decrypt to stdout (default) or to a `0600` file. A connected OpenPGP
card holding the decryption key is tried first, then a software secret
key from the keystore:

```
tcli decrypt secret.asc                 # plaintext to stdout
tcli decrypt secret.asc -o document.txt # writes a 0600 file
cat secret.asc | tcli decrypt -         # ciphertext from stdin
```

### Encrypting and decrypting with `tclig`

`tclig` is the GPG drop-in, so encryption and decryption from the
shell use the same flags `gpg` accepts.

### Encrypting

Encrypt from stdin to a file:

```
echo "secret data" | tclig -e -r <FINGERPRINT> -o secret.gpg
```

Encrypt a file:

```
tclig -e -r <FINGERPRINT> -o document.gpg document.txt
```

Encrypt to multiple recipients (any of them can decrypt):

```
tclig -e -r <FP1> -r <FP2> -r <FP3> -o shared.gpg data.txt
```

Produce ASCII-armored output:

```
tclig -e -a -r <FINGERPRINT> -o secret.asc document.txt
```

Use `--status-fd` to receive `KEY_CONSIDERED`, `BEGIN_ENCRYPTION` and
`END_ENCRYPTION` on a separate descriptor. The last record appears only
after the ciphertext has been written successfully.

### Passphrase encryption

`tclig --symmetric` (`-c`) uses AES-256 with integrity protection and
an iterated, salted SHA-512 passphrase derivation. It needs no key pair.
`--decrypt` recognizes these messages automatically. It can also read
compressed messages and GnuPG 2.4's optional OCB format. Decryption
checks integrity before releasing plaintext and rejects legacy symmetric
messages without integrity protection.

```sh
tclig -c document.txt
tclig -ac document.txt
tclig -d document.txt.gpg
tclig --symmetric -o - < document.txt > encrypted.gpg
```

Encryption of a named input defaults to `FILE.gpg` or `FILE.asc` with
`--armor`. Decryption defaults to stdout, even for named inputs.
Stdin defaults to stdout, and `-o -` selects stdout explicitly.
Use `--yes` to replace a file when encrypting or decrypting a symmetric
message. Wrong passphrases and integrity failures return a nonzero
status and leave the destination untouched. Named output files are
staged privately and must be regular files. Use `-o -` for pipes.

Interactive encryption prompts twice. Message passphrases bypass
the key and PIN cache. For automation, use `--passphrase-fd` or
`--passphrase-file` with a protected source:

```sh
tclig --batch --pinentry-mode loopback --passphrase-fd 0 \
    -c document.txt < passphrase-file
tclig --batch --passphrase-file passphrase-file \
    -d document.txt.gpg
```

The first line supplies the passphrase, including any leading and
trailing spaces. The line can contain up to 65,536 bytes including
its line ending, and cannot contain a NUL byte. An explicit source
takes precedence over `TUMPA_PASSPHRASE`. Avoid `--passphrase STRING`
on shared machines because process listings can expose its value.
`--batch` and `--pinentry-mode loopback` disable interactive prompts
for symmetric messages. Empty passphrases are rejected. With
`--passphrase-fd 0` and no input file, stdin carries the passphrase
line followed by the message. On Windows, use stdin or a passphrase
file; additional Unix file descriptors are unavailable.

`--symmetric` is a standalone encryption mode. Combining it with
recipient encryption or signing is unsupported. When decrypting a
message with both a visible key recipient and a passphrase recipient,
`tclig` tries the key by default. Supply `--passphrase-file`,
`--passphrase-fd` or `--passphrase` to select the message password.
These options fail on a public-key-only message. For key-based
decryption use the usual agent, `TUMPA_PASSPHRASE`, or pinentry.

`--decrypt --list-only` identifies a passphrase-encrypted message
without requesting the passphrase and lists both recipient types
when present. To check a single inner signature
from GnuPG, use `--decrypt --verify-decrypt` and inspect `GOODSIG`,
`BADSIG` or `NO_PUBKEY` on stderr or the requested `--status-fd`.
`DECRYPTION_OKAY` alone only confirms successful decryption.
A bad signature or unavailable signer key makes the command exit with a
nonzero status, but the plaintext is still written. An unsigned message
still decrypts successfully. Without `--verify-decrypt`, signatures are
not checked or mentioned.
Decryption buffers the message in memory; the OpenPGP library limits
integrity-checked SEIPDv1 ciphertext to 1 GiB.

On Unix, passphrase decryption converts CRLF to LF for OpenPGP text
and UTF-8 literal data after any signature check. Binary data stays
byte-for-byte intact. GnuPG's OCB format (packet tag 20) works with a
message passphrase or a local v4 secret key, including a secret subkey
with an offline primary. The smartcard backend cannot decrypt tag 20
messages. For these messages, `--verify-decrypt` checks a single inner
signature.

### Decrypting

Decrypt to stdout:

```
tclig -d secret.gpg
```

Decrypt to a file:

```
tclig -d -o document.txt secret.gpg
```

Decrypt ciphertext piped on stdin (pass `-` as the input file, same
convention as `gpg`):

```
cat secret.gpg | tclig -d -
```

For public-key encryption, `tclig` finds the matching secret key by
inspecting the message's recipient key IDs. For symmetric encryption,
it requests the message passphrase directly.

Output files from decryption are created with `0600` permissions
(owner read/write only).

### Inspecting encrypted files

To see which key IDs a file is encrypted for, without decrypting:

```
tclig --decrypt --list-only encrypted.gpg
```

Output:

```
gpg: public key is CCD470033AD77830
```

---

## Signing and verifying with `tcli`

`tcli` exposes three human-facing commands for OpenPGP signing and
verification of arbitrary files. They are the user-friendly counterpart
to the GPG-shape `tclig` flags that git and `pass` invoke under the
hood: `tcli` picks signers by fingerprint, key ID, or **email**;
defaults to ASCII armor; supports stdin/stdout via `-`; and returns
script-friendly exit codes.

| Command              | What it produces                                            |
|----------------------|-------------------------------------------------------------|
| `tcli sign`          | Detached signature (`<file>.asc` armored, `<file>.sig` binary). |
| `tcli sign-inline`   | Cleartext-signed message; matching smartcard first, software-key fallback. |
| `tcli verify`        | Verifies a detached or cleartext signature; exits 0/1/2.    |

### Detached signatures

Sign a file using its primary key (default = ASCII-armored,
sibling `.asc`):

```
tcli sign report.pdf --signer 62162BC9FA951F481F8457D566B7F2009745BD06
# writes report.pdf.asc
```

Use email instead of fingerprint:

```
tcli sign report.pdf --signer alice@example.com
```

Email matching is case-insensitive and exact. If multiple keys in the
keystore share the same email, `tcli` lists them and refuses to pick;
re-run with `--signer <FINGERPRINT>` to disambiguate.

Produce a binary `.sig` instead of `.asc`:

```
tcli sign report.pdf --signer alice@example.com --binary
# writes report.pdf.sig
```

Override the destination with `-o`/`--output` (use `-` for stdout):

```
tcli sign report.pdf --signer alice@example.com -o /tmp/report.sig --binary
cat report.pdf | tcli sign - --signer alice@example.com -o - > report.sig
```

Reading from stdin (`tcli sign -`) requires `-o`/`--output` because
there is no input filename to derive a default destination from.

### Inline (cleartext) signatures

Cleartext signatures embed the original text inline between
`-----BEGIN PGP SIGNED MESSAGE-----` and `-----BEGIN PGP SIGNATURE-----`.
The signed message stays human-readable. Use `tcli sign-inline`:

```
tcli sign-inline notice.txt --signer alice@example.com
# writes notice.txt.asc
```

Inline signing uses card-first dispatch. If a connected OpenPGP card
holds the selected signing key, `tcli` prompts for the card PIN and the
card produces the signature. Otherwise, `tcli` uses the software secret
key from the keystore and prompts for its passphrase. A card-only key
therefore works while its matching card is connected; if the card is
unavailable or signing fails and no software secret key exists, the
command returns an error. When both backends are available, a failed
card attempt falls back to the software key and `tcli` prints a
warning to stderr naming the card. One exception: if the card rejects
the PIN, the command aborts instead of falling back — silently using
the software key after a wrong PIN would hide the fact that the card's
retry counter was spent, and repeated runs could block the card.

`--binary` is rejected on `tcli sign-inline` (cleartext is text by
definition).

### Verifying

Verify a detached signature using a key from the keystore:

```
tcli verify report.pdf --signature report.pdf.asc
```

Verify a cleartext-signed message in place (no separate signature
file):

```
tcli verify notice.txt.asc
```

Verify against an external public key file (skips the keystore
entirely):

```
tcli verify report.pdf --signature report.pdf.asc --key-file alice.pub
tcli verify notice.txt.asc --key-file alice.pub
```

`--key-file` is always a path to a public-key file (armored or
binary). To use a key already in the keystore, omit `--key-file`;
`tcli` will look the signer up by issuer fingerprint / key ID
embedded in the signature.

Without `--signature`, the input must be a single cleartext-signed
message with no text before or after it. This applies with and without
`--key-file`.

Verify reads the data from stdin too:

```
cat report.pdf | tcli verify - --signature report.pdf.asc
```

(Stdin verify always needs `--signature`; reading both data and an
inline signature from stdin is not supported.)

### Output and exit codes

`tcli verify` prints a human-readable report on stderr, listing
every non-revoked UID (primary first, then `aka …`) plus the verifier
fingerprint. Exit codes:

| Code | Meaning                                                    |
|------|------------------------------------------------------------|
| `0`  | Good signature.                                            |
| `1`  | BAD signature (signer is known, signature does not match). |
| `2`  | Unknown signer (issuer key not in keystore, no `--key-file`). |

Example success output:

```
tcli: Good signature from "Alice <alice@example.com>"
tcli:                 aka "Alice <alice@work.example.com>"
tcli: Primary key fingerprint: 62162BC9FA951F481F8457D566B7F2009745BD06
```

`tcli sign` and `tcli sign-inline` print a one-line confirmation on
stderr (`tcli: Wrote signature to <path>`) and the signing backend
(`Signed with card …` or `Signed with software key …`). All real
output goes to the file or stdout depending on `-o`.

### Difference from `tclig`

`tclig` is the GPG-shape drop-in invoked by git, `pass`, and similar
tools. It uses `gpg`-style flags (`-bsau`, `--detach-sign`, `--verify`
with `[GNUPG:]` status lines) and is unchanged by these `tcli`
commands. You generally won't run `tclig` directly — let git/pass call
it via the GPG-program hook (see [Git signing](#git-signing) and
[Password store (pass)](#password-store-pass)).

For ad-hoc signing of arbitrary files at the shell, prefer
`tcli sign` / `tcli sign-inline` / `tcli verify`: shorter form,
email-based key selection, sane defaults, sensible exit codes.

### Limitations

- `--verify` against an inline-armored signed message (the `gpg
  --sign` form, not `gpg --clearsign`) requires `--with-key
  <PUB_FILE>`. Keystore lookup on that path is not implemented; use
  cleartext (`--sign-inline`) if you want the keystore-lookup
  experience.

---

## Agent (passphrase cache + SSH)

`tcli agent` caches passphrases and user PINs for Tumpa and optionally
serves SSH clients. Its cache socket uses Tumpa's own protocol.
Applications that use the GnuPG Assuan agent protocol need `gpg-agent`.

### GPG passphrase caching only

```
tcli agent
```

`tcli`, `tclig` and `tpass` check the cache before prompting via
pinentry. They cache credentials after a successful operation.

### GPG + SSH agent

```
tcli agent --ssh
tcli agent --ssh -H unix:///tmp/tcli.sock   # custom SSH socket
```

When `--ssh` is passed, the agent also serves SSH authentication
requests. The SSH and GPG caches are shared — a passphrase cached
from a git signing operation is also available for SSH authentication
with the same key.

```
ssh-add -L    # list available SSH keys
ssh user@host # authenticate
```

### PIV keys

On Linux and macOS, `tcli agent --ssh` and `tcli ssh-agent` can also
serve existing PIV ECDSA P-256 keys. Use `tcli piv status SLOT` to
find the SSH fingerprint, then select each key with
`--piv-key SLOT=SHA256:FINGERPRINT`. See [PIV over SSH](ssh-piv.md)
for export, service configuration, forwarding risks and a Debian
`sudo` example.

### On-disk OpenSSH keys (`~/.ssh`)

The SSH agent also serves plain OpenSSH private keys found in
`~/.ssh` (e.g. `id_ed25519`, `id_rsa`). The directory is rescanned
on every `ssh-add -L`, so a freshly generated key shows up without
restarting the agent.

- Any file in OpenSSH private key format is picked up; `*.pub`,
  `known_hosts`, `config`, and other non-key files are ignored.
  Symlinks are not followed — only regular files are served. Like
  OpenSSH, a key file that is readable or writable by group/other
  (e.g. mode 0644) is refused; `chmod 600` it to serve it. The
  permission check applies on Unix only — other platforms have no
  Unix mode bits.
- Encrypted keys are listed without prompting (the public half of an
  OpenSSH key file is stored in cleartext). The passphrase is only
  requested — via pinentry, up to 3 attempts — when the key is first
  used, and is then cached in the shared agent cache under the same
  TTL as GPG passphrases and card PINs.
- Supported key types: Ed25519, ECDSA P-256/P-384/P-521, and RSA
  (`rsa-sha2-256` / `rsa-sha2-512`; legacy SHA-1 `ssh-rsa` signatures
  are refused). FIDO (`sk-*`) and DSA keys are skipped.
- A disk key whose public key matches an identity already served from
  a card or the keystore is not listed twice; the card/keystore entry
  wins.

Set `TUMPA_SSH_DIR` to scan a different directory, or set it to an
empty string to turn disk key scanning off entirely:

```bash
TUMPA_SSH_DIR= tcli agent --ssh        # keystore + cards only
```

### Cache TTL

```
tcli agent --cache-ttl 3600   # 1 hour (default: 1800 = 30 min)
```

Cached passphrases expire after the TTL. A background task sweeps
expired entries every 60 seconds.

### Clearing cached credentials

Drop entries from the running agent without restarting it:

```
tcli cache clear                # clears every cached passphrase and PIN
tcli cache clear <FINGERPRINT>  # clears the cached secrets for one key
```

With no argument, every entry is wiped. With a 40- or 16-hex
fingerprint, the cached passphrase **and** card PIN tied to that key
are dropped (so the next signing or decryption operation will re-prompt
via pinentry). The agent must be running — `tcli cache clear` errors
out with `Agent socket … does not exist. Start it with \`tcli agent\``
if it isn't.

The cache holds OpenPGP credentials and OpenSSH passphrases. PIV PIN
verification lives on the token. Neither the cache TTL nor `tcli cache
clear` ends a PIV session.

### Starting the agent automatically

#### macOS (LaunchAgent via Homebrew)

If you installed `tumpa-cli` via the Homebrew tap, run the bundled
helper once:

```
setup-tumpa-agent
```

It does five things:

1. Stops `brew services` for `tumpa-cli` if it is running, and
   removes any stale `~/Library/LaunchAgents/homebrew.mxcl.tumpa-cli.plist`
   left over from older formula versions.
2. Installs `~/Library/LaunchAgents/in.kushaldas.tumpa.agent.plist`.
   The plist is shipped by the formula and pinned with
   `LimitLoadToSessionType = Aqua` so it loads into the GUI session
   where `pinentry-mac` can draw its dialog window.
3. Bootstraps it via `launchctl bootstrap gui/$(id -u)`.
4. Enables it (defensive — re-enables if a previous
   `launchctl disable` was issued).
5. Verifies via `launchctl print`.

The script is idempotent — re-run after `brew upgrade tumpa-cli`
to pick up plist changes.

Add to your shell profile (`~/.zshrc`):

```bash
export SSH_AUTH_SOCK="$HOME/.tumpa/tcli-ssh.sock"
```

The agent starts automatically on login, restarts if it crashes, and
logs to `/opt/homebrew/var/log/tumpa-agent.log` (or
`/usr/local/var/log/tumpa-agent.log` on Intel).

To stop / start / inspect, the recipes in `tumpa-cli`'s own
`justfile` are convenience wrappers:

```
just mac-agent-status
just mac-agent-stop
just mac-agent-start
just mac-agent-restart
just mac-agent-kickstart    # bypass launchd's spawn throttle
just mac-agent-disable      # persistently disable across reboots
just mac-agent-enable
just mac-agent-uninstall    # bootout + rm plist
```

Plain `launchctl` equivalents:

```bash
launchctl print gui/$(id -u)/in.kushaldas.tumpa.agent
launchctl bootout gui/$(id -u)/in.kushaldas.tumpa.agent
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/in.kushaldas.tumpa.agent.plist
```

> **Why not `brew services start tumpa-cli`?**
> Homebrew's service mechanism cannot emit
> `LimitLoadToSessionType = Aqua`, so the agent loads into the
> Background launchd session — where `pinentry-mac` cannot reach
> WindowServer. Symptoms: passphrase / smartcard PIN prompts hang,
> Tumpa Mail's outbound signing fails with "PIN unavailable", and
> nothing in the logs explains why. The `tumpa-cli` formula
> deliberately omits a `service do` block; `setup-tumpa-agent` is
> the supported path.

##### Manual LaunchAgent (cargo install / non-Homebrew)

If you installed `tcli` from source (`cargo install tumpa-cli`) and
don't have `setup-tumpa-agent`, drop a plist by hand. Replace the
two `__PATH__` placeholders with absolute paths:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>in.kushaldas.tumpa.agent</string>
    <key>ProgramArguments</key>
    <array>
        <string>__PATH_TO_TCLI__</string>
        <string>agent</string>
        <string>--ssh</string>
    </array>
    <key>LimitLoadToSessionType</key>
    <string>Aqua</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>
    </dict>
    <key>StandardOutPath</key>
    <string>__PATH_TO_LOG__</string>
    <key>StandardErrorPath</key>
    <string>__PATH_TO_LOG__</string>
    <key>ProcessType</key>
    <string>Interactive</string>
</dict>
</plist>
```

Save it as `~/Library/LaunchAgents/in.kushaldas.tumpa.agent.plist`,
`chmod 644`, then bootstrap:

```bash
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/in.kushaldas.tumpa.agent.plist
```

`LimitLoadToSessionType = Aqua` is the critical key — without it,
`pinentry-mac` cannot draw its dialog and signing prompts will
appear "unavailable".

#### Linux (systemd user service, recommended)

Choose one service. The [Debian package](debian.md#set-up-the-tumpa-agent)
installs all three in `/usr/lib/systemd/user/` with `/usr/bin/tcli`.
Local copies in `~/.config/systemd/user/` take precedence.

| Unit                          | Runs                     | GPG cache | SSH agent |
|-------------------------------|--------------------------|:---:|:---:|
| `tumpa-agent.service`         | `tcli agent --ssh`       | ✓   | ✓   |
| `tumpa-gpg-agent.service`     | `tcli agent`             | ✓   | —   |
| `tumpa-ssh-agent.service`     | `tcli ssh-agent -H …`    | —   | ✓   |

For a Cargo installation, copy the units from the source checkout:

```bash
mkdir -p ~/.config/systemd/user
cp contrib/systemd/tumpa-*.service ~/.config/systemd/user/
systemctl --user daemon-reload
```

The source units use `%h/.cargo/bin/tcli`. To enable the combined
service and check its log:

```bash
systemctl --user enable --now tumpa-agent.service
journalctl --user -u tumpa-agent.service -f
```

Wire up `SSH_AUTH_SOCK` for every shell the user session spawns via
an `environment.d` drop-in (same pattern `gnome-keyring-daemon`
uses — no `.bashrc`/`.zshrc` hack needed):

```bash
mkdir -p ~/.config/environment.d
echo 'SSH_AUTH_SOCK=${XDG_RUNTIME_DIR}/tcli-ssh.sock' \
    > ~/.config/environment.d/tumpa-ssh-agent.conf
```

Re-login (or `systemctl --user daemon-reexec`) for the environment
drop-in to take effect.

Environment overrides (`PINENTRY_PROGRAM`, `TUMPA_KEYSTORE`,
`RUST_LOG`) can go in `~/.config/tumpa/env` — the units pick it up
automatically. Do **not** put `TUMPA_PASSPHRASE=…` in that file;
prefer pinentry.

For full details and troubleshooting, see
[`contrib/systemd/README.md`](../contrib/systemd/README.md). For the
design rationale (why three units, why user-scoped, why no socket
activation yet), see
[`docs/adr/0004-systemd-user-service.md`](adr/0004-systemd-user-service.md).

#### Linux (without systemd)

If your system uses `runit`, `s6`, `openrc`, or no service manager
at all, add to `~/.bashrc` or `~/.zshrc`:

```bash
if ! pgrep -f "tcli agent" >/dev/null; then
    tcli agent --ssh &
    disown
fi
export SSH_AUTH_SOCK=$(tcli socket ssh)
```

This is a fallback — it does not restart the agent on crash and
only runs in interactive shells.

### Querying socket paths

```
tcli socket                # GPG agent socket
tcli socket ssh     # SSH agent socket
```

Output:

```
$ tcli socket
/home/user/.tumpa/agent.sock

$ tcli socket ssh
/run/user/1000/tcli-ssh.sock
```

Useful for shell profile setup:

```bash
export SSH_AUTH_SOCK=$(tcli socket ssh)
```

The SSH socket defaults to `/run/user/<UID>/tcli-ssh.sock` on Linux
and `~/.tumpa/tcli-ssh.sock` on macOS.

### Without agent

Everything works without the agent — you just get prompted every
time. The agent is purely additive.

### Supported SSH algorithms

| Key type | SSH algorithm | Status |
|---|---|---|
| Ed25519 | `ssh-ed25519` | Supported |
| ECDSA P-256 | `ecdsa-sha2-nistp256` | Supported |
| ECDSA P-384 | `ecdsa-sha2-nistp384` | Supported |
| ECDSA P-521 | `ecdsa-sha2-nistp521` | Supported |
| RSA 2048/4096 | `ssh-rsa` | Supported |

### Security notes

- The agent socket (`~/.tumpa/agent.sock`) is created with `0600`
  permissions (owner only). Security relies on filesystem permissions,
  same trust model as gpg-agent and ssh-agent.
- Passphrases are stored in memory using `Zeroizing<String>` and are
  zeroed when expired or when the agent exits.
- A PID file (`~/.tumpa/agent.pid`) prevents multiple agents from
  running simultaneously.

---

## Hardware OpenPGP cards

`tcli` supports OpenPGP-compatible smart cards for signing, decryption,
and SSH authentication. Regularly tested against:

| Card | Supported algorithms | Notes |
|---|---|---|
| **YubiKey 4 / 5** | RSA 2048/4096, NIST P-256/P-384, Curve25519 | Curve25519 requires firmware ≥ 5.2.3 |
| **Nitrokey 3** | RSA, `Cv25519Modern` (Ed25519 + X25519 per RFC 9580) | Legacy `Cv25519` (EdDSALegacy + ECDH/Curve25519), `Ed448`, and `X448` are rejected at upload time with a clear error |

Other OpenPGP-card implementations may work but aren't on the test matrix.

When uploading a key to a Nitrokey, generate it with `cv25519modern`:

```
tcli generate --cipher cv25519modern
```

Uploading a legacy `Cv25519` key to a Nitrokey exits with an error of
the shape:

```
Error: failed to upload signing slot (primary key) of ABC... to card

Caused by:
    Nitrokey GmbH does not support EdDSALegacy
```

The exact slot label in the first line reflects what was requested
(`signing slot (primary key)`, `signing slot (signing subkey)`, plus
any `--include-encryption` / `--include-authentication` slots). No
APDU is sent to the card in this case — the guard fires before the
factory-reset step, so your card is never left in a half-reset state.

### Card status

```
tcli card status
```

Shows details of all connected OpenPGP cards, similar to
`gpg --card-status`:

```
Manufacturer .....: Yubico
Serial number ....: 04901321
Name of cardholder: Kushal Das
URL of public key : https://kushaldas.in/key.asc
Signature key ....: 0BC1 3512 5EB2 FF9A 0F88  EE1C C65F F007 C757 66ED
Encryption key ...: D2BA F621 2E4C DE54 8C33  0C3D FB82 AA5D 326D A75D
Authentication key: 621B 1339 CDB8 3147 9A4D  EB4F 7C90 F274 9E08 5E1D
Signature counter : 1234
PIN retry counter : 3 0 3
```

If no OpenPGP card is visible, `tcli card status` prints
`No OpenPGP card detected.` If a reader is locked and no card is
visible, `tcli card status` and `tcli card list` report
[Smartcard reader busy](#smartcard-reader-busy) and exit with status 1.

### How card priority works

1. **Signing:** Git, detached signatures, cleartext signatures and
   sign-and-encrypt use the [card-first signing policy](#git-signing).
2. **Decryption:** checks if any connected card holds the encryption
   key. If found, prompts for card PIN and decrypts on-card. Otherwise,
   falls back to software key.
3. **SSH agent:** card-based authentication keys are listed alongside
   software keys and on-disk `~/.ssh` keys. Card keys are preferred
   when both are available.

### PIN entry

OpenPGP PINs are prompted via pinentry, the same way as software key
passphrases. `TUMPA_PASSPHRASE` supports non-interactive OpenPGP PIN
entry. PIV uses a separate local `PIV PIN` prompt.

### Seeing which cards hold a key

`tcli describe <FINGERPRINT>` appends a `Cards:` block when one or
more cards are linked to the cert. One key may live on multiple cards
at once (e.g. a backup card, or signing on YubiKey + auth on Nitrokey
in the same cert), so cards are grouped per ident with a compact
`[S E A]` slot tag (signature, encryption, authentication):

```
sec  ABCDABCDABCDABCDABCDABCDABCDABCDABCDABCD  ed25519  [sign, certify]
     Created:  2024-01-01 12:00:00 UTC
     Expires:  2026-01-01 12:00:00 UTC
     UIDs:
       [primary] Alice <alice@example.com>
     Subkeys:
       12121212...  cv25519       [encryption]
                 Created:  2024-01-01 12:00:00 UTC
       EFEFEFEF...  ed25519       [authentication]
                 Created:  2024-01-01 12:00:00 UTC
     Cards:
       000F:CB9A5355  Nitrokey GmbH (CB9A5355)  [S E A]
       0006:00000001  Yubico (00000001)         [S]
```

The block is sourced from the `card_keys` table — read-only, no PCSC
probe, no PIN prompt. If you don't see a `Cards:` block when you
expect one, the link is missing; run [`tcli card
link`](#linking-a-card-to-a-keystore-key) to repair it.

### Linking a card to a keystore key

When you upload a key to a card, tumpa records a row in the keystore's
`card_keys` table mapping each card slot's fingerprint to the
corresponding key in `~/.tumpa/keys.db`. `tcli describe` uses these
rows. The SSH agent looks up the OpenPGP authentication subkey by
fingerprint in the keystore. PIV discovery reads the selected slot
directly.

If the link is missing (uploaded with an older tumpa build, or the key
landed on the card via `gpg --edit-key … keytocard`), repair it from
the CLI:

```
tcli card link             # link every match across every connected card
tcli card link --dry-run   # show what would be written, touch nothing
```

The command is idempotent (re-running rewrites the same rows), reads
all connected cards via PCSC, and matches every slot fingerprint
against every primary and subkey fingerprint in the keystore
(case-insensitive). It does not prompt for a PIN and does not write
any APDU to the card.

If multiple cards are connected and you only want to link one of
them:

```
tcli card link --card-ident 000F:CB9A5355
```

The `IDENT` is the value shown by `tcli card list`.

To verify the link worked:

```
sqlite3 ~/.tumpa/keys.db \
    "SELECT fingerprint, card_ident, slot FROM card_keys"
```

You should see one row per provisioned slot (`signature`,
`encryption`, `authentication`). After this, `tcli ssh-agent` (or
`tcli agent --ssh`) lists the card's authentication key in
`ssh-add -L` and accepts SSH auth challenges via the card.

### Listing connected cards

`tcli` enumerates every OpenPGP card visible to PCSC with:

```
tcli card list
```

`--list-cards` is always available (no Cargo feature needed). It
should be used on its own; the only exception is `--keystore`, which
is accepted but ignored for this operation.

Sample output:

```
IDENT          MANUFACTURER   SERIAL    HOLDER
0000:00000001  Testcard       00000001  (unset)
000F:CB9A5355  Nitrokey GmbH  CB9A5355  (unset)
```

The IDENT column is the value you pass to `--card-ident` on
`tcli card upload` / `tcli card reset` when more than one card is
attached.

### Uploading a key to a card (experimental)

Builds compiled with `cargo build --features experimental` expose:

```
tcli card upload FINGERPRINT
     [--signing-from primary|sub]      # must be provided
     [--with encryption,authentication] # comma list of extra slots
     [--card-ident IDENT]
```

**Warning — destructive:** `tcli card upload` **factory-resets the
card first** (cardholder name, URL, user PIN, and admin PIN are
cleared to defaults) before writing the selected slots. Only the key
passphrase is prompted; the admin PIN is managed internally and set
to the factory default `12345678` after reset.

With multiple cards attached, pass `--card-ident` (see
`tcli card list` for the value). With a single card, `--card-ident`
can be omitted.

For Nitrokey, the key must be `Cv25519Modern` (Ed25519 + X25519) or
RSA — see the compatibility table above. Legacy `Cv25519`, `Ed448`,
and `X448` keys are rejected before any I/O hits the card.

#### Selecting the signing-slot occupant

By default `tcli card upload` puts the **primary** key into the card's
signing slot (`--signing-from primary`). When a cert carries both a
sign-capable primary and a signing subkey, pass `--signing-from sub`
to put the signing subkey there instead (and leave the primary
off-card).

#### Filling decryption and authentication slots in the same call

`libtumpa` factory-resets the card once per upload invocation, so
multiple sequential uploads would wipe each other. To fill more than
one slot, do it in a single call by passing extra slot names to
`--with` (comma-separated, may be repeated):

- `--with encryption` — also writes the encryption subkey to the
  card's decryption slot.
- `--with authentication` — also writes the authentication subkey
  to the card's authentication slot.

If the cert lacks the requested subkey, libtumpa rejects the upload
**before** the destructive reset.

The GPG `keytocard` equivalent (offline primary, all three subkeys on
the card) is therefore one command:

```
tcli card upload FINGERPRINT \
     --signing-from sub --with encryption,authentication \
     [--card-ident IDENT]
```

For a `Cv25519Modern` cert with a Certify+Sign primary (no separate
signing subkey) the same all-slot pattern keeps the default
`--signing-from primary`:

```
tcli card upload FINGERPRINT \
     --with encryption,authentication \
     [--card-ident IDENT]
```

After the upload, `tcli card status` shows the three slot
fingerprints. They should match the primary's signing slot occupant,
the encryption subkey, and the authentication subkey of the source
cert.

Factory-reset without upload (e.g. to re-provision):

```
tcli card reset [--card-ident IDENT]
```

---

## Passphrase handling

The following acquisition order applies to OpenPGP operations.
[PIV signatures](ssh-piv.md) use the token's verification state and
local pinentry.

### Acquisition order

1. **Agent cache** -- if `tcli agent` is running, cached passphrases
   are returned without prompting. Both `tcli` (GPG mode) and `tpass`
   benefit automatically.

2. **`TUMPA_PASSPHRASE` environment variable** -- if set, used
   immediately. Suitable for scripting, CI/CD, and testing. Do not
   use in production on shared systems (the variable is visible in
   `/proc/<pid>/environ`).

3. **`pinentry` program** -- `tcli` spawns the system's `pinentry`
   (the same program GnuPG uses). This opens a GUI dialog on desktop
   systems or a curses prompt in terminals. Override the program with
   `PINENTRY_PROGRAM`:

   ```
   export PINENTRY_PROGRAM=/usr/bin/pinentry-gnome3
   ```

4. **Terminal prompt** -- if pinentry is not available, `tcli` falls
   back to reading from the terminal via `rpassword`.

When the agent is running and a passphrase is obtained from steps 2-4,
it is automatically stored in the agent cache for future use.

### Agent caching

With `tcli agent` running, passphrases are cached with a configurable
TTL (default 30 minutes). This is especially valuable for:

- `tpass grep` — decrypts every entry without re-prompting
- `tpass init` — reencrypts all entries with a single prompt
- Repeated `git commit -S` — no prompt after the first one

---

## Environment variables

| Variable | Purpose | Default |
|---|---|---|
| `TUMPA_KEYSTORE` | Path to the tumpa keystore database | `~/.tumpa/keys.db` |
| `TUMPA_PASSPHRASE` | Non-interactive passphrase or OpenPGP PIN; ignored for PIV | (prompt) |
| `TUMPA_PIV_KEYS` | Comma-separated `SLOT=SHA256:FINGERPRINT` selections for the SSH agent | (disabled) |
| `TUMPA_SSH_DIR` | Directory scanned for OpenSSH private keys (empty = disable) | `~/.ssh` |
| `PINENTRY_PROGRAM` | Path to the pinentry binary | `pinentry` |
| `RUST_LOG` | Log level (`error`, `warn`, `info`, `debug`, `trace`) | `error` |

---

## Troubleshooting

### "No key found for identifier: ..."

The fingerprint or key ID you provided doesn't match any key in the
tumpa keystore. Run `tcli list` to see available keys. Make
sure the key was imported in the tumpa desktop app.

### "No secret key found for key IDs: ..."

The encrypted message is addressed to a key you don't have the secret
for. Check `tcli list` -- keys marked `sec` can decrypt with
software keys, and keys marked `pub` can decrypt if the corresponding
OpenPGP card is connected. Make sure `pcscd` is running if using a card.

### `ssh-add -L` shows no card identities even with the card plugged in

If `tcli` / `tclig` / `tpass` work but the SSH side advertises nothing,
the most common causes are (in order):

1. `SSH_AUTH_SOCK` is unset or points at the system ssh-agent. Run
   `echo "$SSH_AUTH_SOCK"` and compare against `tcli socket ssh`.
2. The agent isn't serving SSH. `tcli agent` alone binds the GPG
   cache only — use `tcli agent --ssh` (or the systemd
   `tumpa-agent.service` / `tumpa-ssh-agent.service` units).
3. For OpenPGP, compare the authentication fingerprint in `tcli card
   status` with the `[A]` subkey in `tcli describe <FP>`. Import the
   public certificate into the agent's keystore if it is missing.
4. For PIV, compare `tcli piv status SLOT` with the running agent's
   [slot and SSH fingerprint selection](ssh-piv.md).

### Smartcard reader busy

Another process has exclusive access to a PC/SC reader. GnuPG's
`scdaemon` can hold the reader even when `gpg` runs `tclig`.
To check for a `SharingViolation` without entering a PIN:

```sh
env RUST_LOG=card_backend_pcsc=warn tcli card status
```

If GnuPG is installed and no GnuPG card operation is in progress,
leave the card connected and run as your login user:

```sh
gpgconf --kill scdaemon
tcli card status
```

If the card appears, retry the operation. GnuPG can start `scdaemon`
again on demand. If the reader stays busy, close other applications
using the card and check again.

To keep GnuPG for software keys only, add `disable-scdaemon` on its
own line to `gpg-agent.conf` in the directory printed by
`gpgconf --list-dirs homedir` (normally `~/.gnupg`). This disables
GnuPG card operations, including card authentication via `gpg-agent`.
When GnuPG is idle, apply the setting:

```sh
gpgconf --kill scdaemon
gpgconf --reload gpg-agent
```

On Debian, see [Run without GnuPG agents](debian.md#run-without-gnupg-agents)
for the optional package removal. Tumpa still needs `pcscd` on Linux.

### Failed to enumerate OpenPGP cards

Make sure `pcscd` is running:

```
sudo systemctl start pcscd.socket
```

And that your card reader is recognized:

```
pcsc_scan
```

### pinentry doesn't appear

Check that `pinentry` is installed:

```
which pinentry
```

Install it if missing:

```
# Debian/Ubuntu
sudo apt install pinentry-gnome3   # or pinentry-curses

# Fedora
sudo dnf install pinentry-gnome3

# macOS
brew install pinentry-mac
# (the `tumpa-cli` formula already pulls this in; only needed
#  for cargo-installed setups)
```

On macOS, if the agent prompts hang or report "unavailable", check
that the LaunchAgent is in the **Aqua** session — not Background.
Confirm with:

```bash
launchctl print gui/$(id -u)/in.kushaldas.tumpa.agent | grep sessiontype
# expect: sessiontype = Aqua
```

If it says `Background` (or no value), the agent was loaded by
`brew services` rather than by `setup-tumpa-agent` — pinentry-mac
cannot reach WindowServer from a Background-session process. Fix
with:

```bash
brew services stop tumpa-cli
setup-tumpa-agent
```

Set `PINENTRY_PROGRAM` if the binary has a non-standard name:

```
export PINENTRY_PROGRAM=/usr/local/bin/pinentry-mac
```

### pass says "encryption failed" or "decryption failed"

For a card key, check `tcli card status` first. Use the
[reader diagnostics](#smartcard-reader-busy) for access errors.
Broad debug logging can expose PINs in smart card commands.

Common causes:

- The key fingerprint in `.gpg-id` doesn't match any key in the
  tumpa keystore
- The secret key's passphrase is wrong (pinentry will prompt again)
- The key is revoked or expired

### git says "failed to sign the data"

1. Check the effective settings in the affected repository. Git can
   invoke `tclig` directly or through Debian's `gpg` alternative.

   ```
   git config --show-origin --get gpg.program
   git config --show-origin --get user.signingkey
   tcli list
   ```

2. For a card key, run `tcli card status` and check the signature
   fingerprint. If the reader is busy, [release it](#smartcard-reader-busy).

3. Test the configured key directly. This creates a real signature
   without creating a commit:

   ```
   key=$(git config --get user.signingkey)
   printf 'signing check\n' | tclig -bsau "${key:?set user.signingkey}"
   ```

### `gpg: unknown option --verify` after upgrading

You have `git config gpg.program tcli`, or a `gpg2` symlink
pointing at `tcli`. As of tumpa-cli 0.2 the GPG drop-in lives in a
separate binary, `tclig`. Re-point the setting:

```
git config --global gpg.program tclig
ln -sf $(which tclig) ~/bin/gpg2
```

### Verifying the setup

Quick end-to-end check:

```
# Sign and verify
echo "hello" | tclig -bsau <FP> > /tmp/test.sig
echo "hello" | tclig --verify /tmp/test.sig -

# Encrypt and decrypt
echo "secret" | tclig -e -r <FP> -o /tmp/test.gpg
tclig -d /tmp/test.gpg

# Clean up
rm /tmp/test.sig /tmp/test.gpg
```
