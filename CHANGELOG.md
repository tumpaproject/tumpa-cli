# Changelog

All notable changes to tumpa-cli are documented in this file.
Older releases (before 0.6.1) are documented by their git tags and
commit history.

## [0.6.8] - 2026-12-31

### Changed

- Updated `libtumpa` to 0.5.3 and `wecanencrypt` to 0.20.1. Opening an
  existing keystore automatically upgrades it to schema v10, rebuilds
  the subkey index and refreshes cached user IDs, expiry dates and
  revocation status.
- Updated `ssh-agent-lib` to 0.6.0 and `keyroost-piv` to 0.18.0. The SSH
  agent continues to accept signing requests only for plain public keys.
- Updated `base64`, `flate2`, `rpassword`, `tokio`, `windows-sys` and
  transitive dependencies.
- `tcli verify --key-file` without `--signature` accepts only a
  cleartext-signed message with no text around it, as verification
  against the keystore already did.
- `tclig --decrypt --verify-decrypt` exits with a nonzero status when the
  signature is bad. It still writes the plaintext.

### Fixed

- `VALIDSIG` status lines contain all fields, so git reports the correct
  `%GF` and `%GP` fingerprints.
- Copying a second password with `tpass --clip` before the timeout no
  longer puts the first one back on the clipboard.
- `tpass init` commits the signature of `.gpg-id` to git.

### Security

- Signature verification reports the fingerprint of the key that made the
  signature. Previously a signer could claim the fingerprint of a key that
  was not in the keystore, which also bypassed
  `PASSWORD_STORE_SIGNING_KEY` in `tpass`.
- `tcli verify` rejects expired and future-dated cleartext signatures, and
  those from subkeys that may not sign, as it did for detached signatures.
- `tcli ssh-export` removes control characters from the key comment. A line
  break in a user ID could add another key to an `authorized_keys` file.
- User IDs, recipients, card data and file names can no longer add lines or
  terminal escape codes to the output of `tcli`, `tclig` and `tpass`, or
  forge `[GNUPG:]` status lines in error messages.
- `tpass mv` and `tpass cp` re-encrypt a single entry when the destination
  has different recipients.
- `tpass edit` removes the decrypted temporary file when the editor cannot
  start or encryption fails.
- The keystore now indexes only subkeys with verified bindings. Signing
  subkeys also need a valid back-signature.
- Software and smartcard decryption now limit decompressed messages to
  64 MiB. Smartcards report a single error for invalid ciphertext while
  keeping PIN and connection errors distinct.
- Web Key Directory lookups now require direct HTTPS and a valid,
  self-certified user ID matching the requested email address.
- `tpass --clip` no longer puts the password and the previous clipboard
  content in the arguments of its background process, where other local
  users could read them until the clipboard was cleared.

## [0.6.7] - 2026-12-23

### Changed

- Updated `pgp` to 0.23.1. During decryption, it now skips RSA session
  keys that do not match the message. It also clears more sensitive
  data from memory.
- Updated `rtoolbox` to 0.0.7, `thiserror` and `thiserror-impl` to
  2.0.24, and `uuid` to 1.30.0.

## [0.6.6] - 2026-12-22

### Changed

- Bumped the version to 0.6.6 for release workflow changes only.
  The workflow now publishes to crates.io as its final step, after all
  platform builds, Windows attestation, and GitHub release draft creation
  succeed.
- macOS releases now provide separate Intel and Apple Silicon archives.
  The universal archive has been removed.

## [0.6.5] - 2026-12-22

### Security

- `tcli export --binary` could include secret primary
  and subkey packets when a secret key was stored. Both binary and
  armored exports now contain only public material. Treat previously
  shared binary exports of secret keys as potential key disclosures.

### Added

- `tcli desc` is an alias for `tcli describe`. Both accept a fingerprint,
  key ID, or key file.
- `tpass show`, `insert`, and `generate` accept PassFF paths that start
  with `/` and resolve them relative to the password store.
- On Linux and macOS, the SSH agent can serve selected YubiKey PIV
  P-256 keys. Use `tcli piv status` and `tcli piv ssh-export` to inspect
  an existing key. See [PIV over SSH](docs/ssh-piv.md) for setup.
- `just deb` builds `tumpa-cli` and `tpass` Debian packages. The first
  registers `tclig` for `gpg` and `gpg2`. The second requires the matching
  `tumpa-cli` version and registers `tpass` for `pass`. See the
  [Debian guide](docs/debian.md) for compatibility and migration notes.
- `tclig` accepts `--import`, `--export`, `--show-keys`, `--fingerprint`, `--dearmor`,
  `--homedir`, and `--symmetric` (`-c`). `--decrypt` recognizes
  passphrase-encrypted messages. Colon listings include primary and
  subkey `fpr` records.
- `--homedir DIR` uses a separate Tumpa database at `DIR/keys.db`
  and bypasses the default agent cache.
- The release workflow now builds a Windows x64 ZIP containing
  `tcli.exe`, `tclig.exe`, the desktop PIN prompt, and a WSL wrapper.
  A PowerShell script also builds the Windows executables from source.
- The Windows installer supports per-user installation, optional PATH and
  agent startup settings, and upgrades that preserve the user's keystore.
  Maintainers can sign the executables, installer and uninstaller on Fedora.
- The manual **Build Windows executables** workflow produces a downloadable
  ZIP of the three unsigned executables from the selected branch.
- Git for Windows and WSL Git can sign and verify commits and tags
  using the same Windows keystore and a YubiKey connected to Windows.
  The WSL wrapper runs the Windows executables, preserves piped data
  and exit codes, and translates Git's temporary signature path for
  verification. See the [Windows and WSL setup guide](docs/windows.md).
- On Windows, `tcli agent` caches credentials through a local named
  pipe restricted to the current user. Add `--ssh` to serve Windows
  OpenSSH as well. `tcli socket ssh` prints the pipe name to use for
  `SSH_AUTH_SOCK`. The setup guide includes automatic startup at sign-in.
- The bundled `tumpa-pinentry.exe` opens a masked Windows desktop
  dialog for PINs and passphrases, including requests from WSL. It
  preserves spaces and non-ASCII characters. Set `PINENTRY_PROGRAM`
  to choose another helper. If the bundled helper is unavailable,
  Tumpa also checks for Gpg4win and GnuPG pinentry installations.

### Changed

- `tclig` supports SOPS encryption and decryption through standard input
  and output, including the GPG compatibility flags SOPS passes.
- Updated to wecanencrypt 0.19.1, libtumpa 0.5.1, and pgp 0.23.0. Key listings
  use Jiff timestamps and retain the GnuPG colon format for creation and expiry.
- CI builds the Windows executables and tests the PIN dialog and
  Git tag signing and verification from both Windows and WSL.
- Git and EditorConfig now default repository text files to LF so
  Windows checkouts and edits keep shell scripts usable on Linux and WSL.

### Fixed

- When a signing key is available only on a smart card, signing now
  reports card errors without prompting for a software key passphrase.
  Card discovery and signing report when another application has
  exclusive access to a reader.
- The SSH agent checks reader presence before direct signing and clears
  cached OpenPGP PINs when it loses track of an authentication slot.
  The combined agent rejects alternate paths to its credential socket
  when binding the SSH listener.
- `tclig --verify SIGNATURE FILE` now checks the named data file.
  An unknown signer returns exit status 2 and still emits `NO_PUBKEY`.
  Git's `--verify SIGNATURE -` continues to read stdin.
- `tcli import` exits unsuccessfully if an input fails, while retaining
  keys imported successfully from other inputs. Both import commands
  check identity and subkey bindings before updating the database.
- `tcli export` accepts v6 primary and subkey fingerprints.
- Both import commands preserve verified primary revocations appended
  to a binary certificate and accept standalone revocations for stored
  keys. Reimport the original backup if an earlier import lost a revocation.
- GnuPG subkey-only backups can sign and decrypt with local subkeys.
  Importing a full backup later restores missing secret key material.
  `tclig -K` shows which packets have local secret material.
- GnuPG tag 20 OCB messages can be decrypted with local v4 secret keys.
- `tclig --encrypt --status-fd` reports the recipients and emits
  `END_ENCRYPTION` after successfully writing the ciphertext.
- For passphrase-encrypted messages, `tclig` emits `DECRYPTION_INFO`
  only after successful decryption and reports the payload cipher.
- `tclig` shows revoked identities, marks subkeys of revoked primaries
  as revoked and reports primary key capabilities from verified key flags.
- `tclig` can decrypt a message addressed to both a key and a passphrase
  using an explicit message passphrase. On Unix, passphrase decryption
  restores local line endings for text after signature verification.
- SSH ECDSA signature conversion builds without deprecated generic-array
  calls for P-256, P-384 and P-521.
- Colon key listings report key sizes and algorithm IDs and escape
  delimiters in user IDs.
- On Unix, pinentry passphrases retain trailing spaces and decode
  Assuan escapes, including `%25` for a literal percent sign.

## [0.6.4] - 2026-07-31

### Added

- `tcli sign-inline` now supports OpenPGP smart cards: card-first
  dispatch tries a connected card holding the signing key (prompting
  for the card PIN) before falling back to the software secret key in
  the keystore. Card-only keys can therefore produce cleartext
  signatures while their card is connected. Detached `tcli sign`
  already worked this way.
- When card signing fails and the command falls back to the software
  key, a warning naming the card is printed to stderr, so the
  downgrade from hardware to software is never silent.

### Security

- A wrong card PIN no longer falls through to the software-key
  fallback. Previously a mistyped PIN spent one of the card's retry
  attempts (typically 3 before the card blocks) while the command
  silently succeeded with the software key, so repeated runs could
  block the card without the user ever noticing. All card-first
  paths now abort with the PIN error instead: `tcli sign`,
  `tcli sign-inline`, `tclig` (git signing, including clearsign),
  `tcli encrypt --sign`, decrypt (`tclig -d`, `tcli decrypt`), and
  `tpass` (which now also pre-verifies the card PIN before the
  decrypt round-trip, like the other paths).
- Fallback is blocked only on a *typed* PIN rejection
  (`PinIncorrect`/`PinBlocked` from the card). Transport and card
  state errors (reader unplugged, applet errors) still fall back to
  the software key, and no longer clear the agent's cached PIN since
  it was never evaluated.
- Rejection classification no longer trusts wecanencrypt's
  `PinIncorrect` variant alone: with wecanencrypt 0.16.3 +
  openpgp-card 0.6.1 a wrong PIN (status word 63CX) surfaces as an
  unclassified card error whose text is "Password not checked, N
  allowed retries", which would have been treated as a transport
  error — silently re-enabling the fallback and keeping the wrong
  PIN cached. tumpa-cli now recognizes the rejection texts directly,
  and the classification unit test drives real `openpgp_card` errors
  through wecanencrypt's conversion end-to-end so a future change in
  either crate's error strings fails the test instead of silently
  reopening the hole.
- The card-to-software fallback warning is printed by `tclig` as
  well (both detached and clearsign), not just `tcli sign` /
  `tcli sign-inline` — git signing was the path where a silent
  downgrade would accumulate unnoticed.

### Changed

- Dependencies updated: libtumpa 0.4.3 -> 0.4.5, wecanencrypt
  0.16.2 -> 0.16.3, pgp 0.19 -> 0.20. pgp stays exactly in lockstep
  with wecanencrypt's own pgp dependency, as required for consistent
  signature parsing in `verify`.

### Fixed

- Homebrew formula: fixed the `tclig` symlink so git can invoke the
  GPG drop-in.

## [0.6.3] - 2026-07-03

### Added

- The SSH agent (`tcli ssh-agent` / `tcli agent --ssh`) now serves
  plain OpenSSH private keys from `~/.ssh` alongside card and
  keystore identities, so it can replace `ssh-agent` outright (#39,
  #44, ADR 0011).
  - The directory is rescanned on every identity request, so newly
    generated keys appear without restarting the agent. Override the
    directory with `TUMPA_SSH_DIR`; set it empty to disable.
  - Encrypted keys are listed without prompting; the passphrase is
    requested via pinentry only at sign time (up to 3 attempts) and
    cached in the shared agent cache. Comments for encrypted keys
    fall back to the sibling `.pub` file.
  - Supported types: Ed25519, ECDSA P-256/384/521, RSA
    (`rsa-sha2-256`/`rsa-sha2-512`; legacy SHA-1 `ssh-rsa` is
    refused). FIDO (`sk-*`) and DSA keys are skipped. Keys already
    served from a card or the keystore are not listed twice.

### Security

- Disk key files follow OpenSSH's strict permission rules: a key
  readable or writable by group/other (e.g. mode 0644) is refused at
  both scan and sign time (Unix only; other platforms have no Unix
  mode bits).
- Symlinks in the key directory are never followed. On Unix the key
  file is opened once with `O_NOFOLLOW`/`O_NONBLOCK` and every guard
  (regular file, 64 KiB size cap, permissions) plus the read applies
  to that open handle, so nothing can be swapped in between a check
  and the read.
- The requested public key is re-verified after the sign-time
  re-read, so a key file replaced between scan and sign fails fast
  instead of prompting for a passphrase or returning a signature the
  client rejects.
- Private key file contents are held in zeroizing buffers that are
  wiped when parsing ends.

### Changed

- Disk key scanning, key file reads, pinentry prompting, and the
  bcrypt passphrase decrypt all run on the async runtime's blocking
  pool, so filesystem or user-interaction latency cannot stall other
  agent sessions.
- Dependencies updated; RUSTSEC-2026-0194 is ignored (no fixed
  release available). libtumpa 0.4.2 -> 0.4.3.

### Fixed

- RSA signature flag precedence is now identical across the card,
  keystore, and disk key signing paths: `rsa-sha2-256` wins when a
  client sets both SHA-2 flags, matching OpenSSH's own agent.
- I/O errors while scanning `~/.ssh` (permission denied, transient
  failures) are logged instead of silently swallowed, so an
  unreadable key cannot disappear without a trace.
- Key files with stray leading whitespace are parsed correctly
  instead of passing discovery and then failing at sign time.

## [0.6.2] - 2026-06-22

### Added

- `tcli encrypt` and `tcli decrypt` subcommands: human-facing file
  and stdin encryption/decryption backed by the tumpa keystore
  (ADR 0010).

### Changed

- wecanencrypt 0.16.2.

## [0.6.1] - 2026-05-23

### Added

- Linux touch-confirmation banners via desktop notifications
  (notify-rust): a banner appears when an OpenPGP card is waiting
  for a touch, matching the existing macOS behavior.

## [0.6.0] - 2026-05-04

See the `v0.6.0` git tag and commit history.
