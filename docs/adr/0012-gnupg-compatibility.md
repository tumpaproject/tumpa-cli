# ADR 0012: Preserve GnuPG certificate and message semantics

## Status

Accepted

## Date

2026-12-22

## Context

GnuPG backups can contain a primary key revocation after the last
subkey. The rPGP composed-key parser can discard that signature while
filtering subkey bindings. A successful import would then leave a
revoked certificate looking usable.

GnuPG also exports a placeholder for the primary secret packet with
`--export-secret-subkeys`. The usual merge rule keeps a stored secret
packet when fingerprints match. Applying it to a placeholder prevents
a later full backup from restoring the primary.

Two other distinctions matter for interoperability. A single message
can have both public-key and passphrase recipients. Signed text uses
canonical line endings that may differ from the local output format.

## Decision

### Read and verify one certificate at a time

`tcli import`, `tclig --import` and `tclig --show-keys` share a packet
reader. Group packets by primary key and set aside primary revocations
before composing each certificate. Verify each revocation against the
primary with rPGP and attach it to the certificate before validation,
display or storage. Reject a mismatched revocation with its certificate.
Successful imports of other certificates remain in the database.

For a standalone revocation, use issuer metadata to locate a stored
certificate and verify the signature against the actual primary before
merging. An unknown issuer or unsupported revocation fails the import.
File inspection never opens a keystore, so it requires the certificate.

### Preserve real secret packets

Continue using the merge policy in [ADR 0002](0002-merge-on-reimport.md).
Exclude GNU dummy and card-reference packets from counts of available
secret material. After merging, fill a placeholder only from a real
secret packet with the same fingerprint. Keep the merged bindings and
revocations. A partial backup cannot displace an existing real secret.

When the primary is a placeholder, let the software decryptor unlock
the addressed subkey. Cache the passphrase only after successful
decryption. Card selection and rejected-PIN handling stay unchanged.

### Use the same listing rules for files and stored keys

Display revoked identities. A revoked primary makes all its identities
and subkeys effectively revoked. Read primary capabilities from live,
verified self-signatures, using the direct-key signature for v6 keys.
They describe the certificate independently of local secret availability.

### Choose the recipient before prompting

Inspect both types of session key packet for decryption and
`--list-only`. On mixed messages, an explicit message passphrase
selects the symmetric path. Otherwise prefer the visible key recipient.
Reject explicit message passphrases on public-key-only input. A failed
password attempt ends the operation without trying a different credential.

For symmetric messages, finish integrity checks and any requested
signature verification on the original bytes. On Unix, convert CRLF
to LF only for text and UTF-8 literal packets before writing output.

## Consequences

The reader buffers one certificate's packets in addition to the input
bytes. These changes require no database migration. A previously lost
revocation must be imported again from the original source.

The CLI still creates symmetric and public-key messages separately.
For GnuPG tag 20 OCB messages, use rPGP's explicit GnuPG AEAD option
with a message passphrase or a local v4 secret key. Keep unauthenticated
legacy decryption disabled. The smartcard backend lacks this option,
so skip card prompts for tag 20. Finish authenticated reads before
publishing plaintext or caching a password.

Tests exercise both CLI import paths and compare listings, public
exports, restored keys and decrypted bytes with GnuPG in disposable homes.
