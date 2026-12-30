//! GPG-shape decrypt wrapper.
//!
//! `libtumpa::decrypt` handles key resolution and standard OpenPGP messages.
//! This module owns GnuPG tag 20 software decryption, I/O, the pinentry
//! prompts, the card-first dispatch glue, and the `gpg --decrypt
//! --list-only` shape that `pass` greps for.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use libtumpa::decrypt as ltd;
use libtumpa::decrypt::DecryptVerifyOutcome;
use libtumpa::verify::sanitize_uid_for_status;
use libtumpa::{Passphrase, Pin};
use pgp::composed::{DecryptionOptions, Deserializable, Edata, Message, SignedSecretKey, TheRing};
use pgp::types::{KeyDetails, KeyVersion, Password};
use zeroize::Zeroizing;

use crate::card_touch::{self, Op as TouchOp};
use crate::gpg::io::{read_input, write_output};
use crate::gpg::sign::{verify_card_pin, CardPinError};
use crate::gpg::{primary_uid, symmetric};
use crate::pinentry;
use crate::store;

/// Did this card attempt fail because the card judged and rejected the
/// PIN (propagated from [`verify_card_pin`])?
///
/// Same rule as the signing paths: a rejected PIN already spent a card
/// retry, so the software fallback must not run — repeated decrypts
/// would keep burning retries while appearing to succeed. Transport
/// and state errors keep falling back.
fn rejected_card_pin(e: &anyhow::Error) -> bool {
    matches!(
        e.downcast_ref::<CardPinError>(),
        Some(CardPinError::Rejected(_))
    )
}

/// Listing and decryption share the same recipient inspection.
fn inspect(ciphertext: &[u8], mut status: impl Write) -> Result<symmetric::Recipients<'_>> {
    let result = symmetric::inspect(ciphertext);
    if result.is_err() {
        writeln!(status, "[GNUPG:] NODATA 1")?;
    }
    result
}

/// Write decrypted plaintext to `output`, or to stdout when `output` is
/// `None` or the `-` stdio sentinel.
///
/// GnuPG treats `-o -` as "write to stdout"; mirroring that here means
/// `tclig -d -o -` (and `tcli decrypt -o -`) stream to stdout instead of
/// creating a file literally named `-`. File output is tightened to
/// `0600` on Unix.
fn write_plaintext(output: Option<&PathBuf>, plaintext: &[u8], overwrite: bool) -> Result<()> {
    let path = output.map_or(Path::new("-"), PathBuf::as_path);
    write_output(path, overwrite, |out| {
        out.write_all(plaintext)?;
        Ok(())
    })
}

/// Decrypt a file.
///
/// Reads ciphertext from `input`, determines which secret key can decrypt
/// it, prompts for the passphrase, and writes plaintext to `output`
/// (or stdout if None or `-`).
pub fn decrypt(
    input: &Path,
    output: Option<&PathBuf>,
    keystore_path: Option<&PathBuf>,
) -> Result<()> {
    decrypt_with_options(
        input,
        output,
        keystore_path,
        false,
        symmetric::Options::default(),
        std::io::sink(),
    )
}

/// Inspect the message before opening a database. Only public-key recipients
/// and verification of an inner signature require a keystore.
pub fn decrypt_with_options(
    input: &Path,
    output: Option<&PathBuf>,
    keystore_path: Option<&PathBuf>,
    verify: bool,
    options: symmetric::Options,
    mut status_out: impl Write,
) -> Result<()> {
    let ciphertext = read_input(input)?;
    let symmetric::Recipients {
        key_ids,
        passphrase,
        message,
    } = inspect(&ciphertext, &mut status_out)?;
    // An explicit message password selects the SKESK on mixed messages.
    // Otherwise keep the normal card/software path for visible recipients.
    let password = passphrase.filter(|_| key_ids.is_empty() || options.passphrase.is_some());
    let symmetric = password.is_some();
    let decrypted = if let Some(recipient) = password {
        symmetric::decrypt(
            message,
            recipient,
            &options,
            verify,
            keystore_path,
            &mut status_out,
        )
    } else {
        anyhow::ensure!(
            options.passphrase.is_none(),
            "Explicit passphrase options require a symmetric message"
        );
        let keystore = store::open_keystore(keystore_path)?;
        if matches!(
            &message,
            Message::Encrypted {
                edata: Edata::GnupgAeadData { .. },
                ..
            }
        ) {
            decrypt_gnupg_aead(message, &keystore, &key_ids, verify)
        } else if verify {
            decrypt_verify_for_keys(&ciphertext, &keystore, &key_ids)
        } else {
            decrypt_for_keys(&ciphertext, &keystore, &key_ids).map(|plaintext| {
                ltd::DecryptVerifyResult {
                    plaintext,
                    outcome: DecryptVerifyOutcome::Unsigned,
                }
            })
        }
    };

    let mut unverified_signature = false;
    let result = decrypted.and_then(|result| {
        // Keep existing public-key overwrite behavior.
        write_plaintext(output, &result.plaintext, !symmetric || options.overwrite)?;
        writeln!(status_out, "[GNUPG:] DECRYPTION_OKAY")?;
        if verify {
            emit_signature_status(&mut status_out, &result.outcome)?;
            unverified_signature = matches!(
                result.outcome,
                DecryptVerifyOutcome::Bad { .. } | DecryptVerifyOutcome::UnknownKey { .. }
            );
        }
        if symmetric {
            writeln!(status_out, "[GNUPG:] GOODMDC")?;
        }
        Ok(())
    });
    if result.is_err() {
        writeln!(status_out, "[GNUPG:] DECRYPTION_FAILED")?;
    }
    if symmetric {
        writeln!(status_out, "[GNUPG:] END_DECRYPTION")?;
    }
    result?;
    // Decryption worked, so the plaintext and DECRYPTION_OKAY stay. Fail
    // when an inner signature is bad or its signer is unavailable, so an
    // exit-code-only caller cannot mistake it for a verified signature.
    anyhow::ensure!(
        !unverified_signature,
        "Signature on decrypted message could not be verified"
    );
    Ok(())
}

/// GnuPG tag 20 requires an explicit rPGP opt-in. The card backend
/// cannot decrypt it, so only prompt for a matching local v4 secret.
fn decrypt_gnupg_aead(
    message: Message<'_>,
    keystore: &wecanencrypt::KeyStore,
    key_ids: &[String],
    verify: bool,
) -> Result<ltd::DecryptVerifyResult> {
    for id in key_ids {
        let (data, info) = match libtumpa::store::resolve_recipient(keystore, id) {
            Ok((data, info)) => (Zeroizing::new(data), info),
            Err(libtumpa::Error::KeyNotFound(_)) => continue,
            Err(e) => return Err(e.into()),
        };
        if !info.is_secret || info.key_version != KeyVersion::V4 {
            continue;
        }
        let (key, _) = SignedSecretKey::from_reader_single(data.as_slice())?;
        let local = |key_id: &[u8], params: &pgp::types::SecretParams| {
            hex::encode_upper(key_id) == *id && crate::keystore::has_local_secret(params)
        };
        let primary = &key.primary_key;
        if !local(primary.legacy_key_id().as_ref(), primary.secret_params())
            && !key
                .secret_subkeys
                .iter()
                .any(|sk| local(sk.key.legacy_key_id().as_ref(), sk.key.secret_params()))
        {
            continue;
        }
        let desc = format!(
            "Enter passphrase to decrypt with key {}",
            primary_uid(&info)
        );
        let pass = pinentry::get_passphrase(&desc, "Passphrase", Some(&info.fingerprint))?;
        let password = Password::from(pass.as_str());
        let ring = TheRing {
            secret_keys: vec![&key],
            key_passwords: vec![&password],
            decrypt_options: DecryptionOptions::new().enable_gnupg_aead(),
            ..Default::default()
        };
        // Finish authentication before releasing any bytes or caching a password.
        let mut plaintext = Zeroizing::new(Vec::new());
        let decrypted = message
            .decrypt_the_ring(ring, true)
            .and_then(|(msg, _)| msg.decompress())
            .and_then(|mut msg| {
                msg.read_to_end(&mut plaintext)?;
                Ok(msg)
            })
            .map_err(|_| {
                pinentry::clear_cached_passphrase(&info.fingerprint);
                anyhow::anyhow!("Decryption failed")
            })?;
        let outcome = if verify && decrypted.is_signed() {
            symmetric::verify_signature(&decrypted, &plaintext, keystore)?
        } else {
            DecryptVerifyOutcome::Unsigned
        };
        pinentry::cache_passphrase(&info.fingerprint, &pass);
        return Ok(ltd::DecryptVerifyResult { plaintext, outcome });
    }
    anyhow::bail!("GnuPG tag 20 decryption requires a local v4 secret key")
}

fn decrypt_for_keys(
    ciphertext: &[u8],
    keystore: &wecanencrypt::KeyStore,
    key_ids: &[String],
) -> Result<Zeroizing<Vec<u8>>> {
    log::debug!("Message encrypted for key IDs: {:?}", key_ids);

    // Try card first, then software (matches signing priority)
    match try_decrypt_on_card(ciphertext, keystore) {
        Ok(pt) => Ok(pt),
        Err(card_err) if rejected_card_pin(&card_err) => Err(card_err),
        Err(card_err) => {
            log::info!(
                "Card decryption not available ({}), trying software key",
                card_err
            );
            decrypt_with_software(ciphertext, keystore, key_ids, &card_err)
        }
    }
}

/// Try to decrypt using a connected OpenPGP card via libtumpa, prompting
/// for the PIN here in tumpa-cli.
fn try_decrypt_on_card(
    ciphertext: &[u8],
    keystore: &wecanencrypt::KeyStore,
) -> Result<Zeroizing<Vec<u8>>> {
    let card = ltd::find_decryption_card(keystore, ciphertext)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .ok_or_else(|| anyhow::anyhow!("No card with matching decryption key found"))?;

    let uid = primary_uid(&card.key_info);

    let mut desc = format!(
        "Please unlock the card\n\nNumber: {}",
        card.card.serial_number
    );
    if let Ok(info) = wecanencrypt::card::get_card_details(Some(&card.card.ident)) {
        if let Some(ref raw) = info.cardholder_name {
            let name = pinentry::format_cardholder_name(raw);
            if !name.is_empty() {
                desc.push_str(&format!("\nHolder: {}", name));
            }
        }
    }
    desc.push_str(&format!("\n\nDecrypting for: {}", uid));

    card_touch::maybe_notify_touch(TouchOp::Decrypt, Some(&card.card.ident));
    let pin = pinentry::get_passphrase(&desc, "PIN", Some(&card.key_info.fingerprint))?;
    verify_card_pin(&card.card.ident, &pin, &card.key_info.fingerprint)?;
    let pin_obj = Pin::new(pin.as_bytes().to_vec());

    match ltd::decrypt_on_card(&card.key_data, ciphertext, &pin_obj, Some(&card.card.ident)) {
        Ok(z) => {
            pinentry::cache_pin(&card.key_info.fingerprint, &pin);
            Ok(Zeroizing::new(z.to_vec()))
        }
        Err(e) => {
            pinentry::clear_cached_pin(&card.key_info.fingerprint);
            Err(anyhow::anyhow!("{e}")).context("Card decryption failed")
        }
    }
}

/// Software fallback: find a secret key in the keystore for one of the
/// recipient key IDs, prompt for its passphrase, and decrypt.
fn decrypt_with_software(
    ciphertext: &[u8],
    keystore: &wecanencrypt::KeyStore,
    key_ids: &[String],
    card_err: &anyhow::Error,
) -> Result<Zeroizing<Vec<u8>>> {
    let (key_data, key_info) = ltd::find_software_decryption_key(keystore, ciphertext)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Card decryption failed: {}\nNo software secret key found for key IDs: {}",
                card_err,
                key_ids.join(", ")
            )
        })?;

    let desc = format!(
        "Enter passphrase to decrypt with key {}",
        primary_uid(&key_info)
    );
    // `Passphrase` is `Zeroizing<String>`; pass the value libtumpa
    // expects directly without a plaintext `to_string()` copy.
    let passphrase: Passphrase =
        pinentry::get_passphrase(&desc, "Passphrase", Some(&key_info.fingerprint))?;

    match ltd::decrypt_with_key(&key_data, ciphertext, &passphrase) {
        Ok(z) => {
            pinentry::cache_passphrase(&key_info.fingerprint, &passphrase);
            Ok(Zeroizing::new(z.to_vec()))
        }
        Err(e) => {
            pinentry::clear_cached_passphrase(&key_info.fingerprint);
            Err(anyhow::anyhow!("{e}")).context("Decryption failed")
        }
    }
}

/// Decrypt + verify in one pass, emitting GnuPG-shape `[GNUPG:]` status
/// lines for the inner signature so PGP/MIME callers (Mail extension)
/// can render lock + signed-by chrome correctly.
///
/// Card-first dispatch: when the decryption subkey lives on a connected
/// card, the card decrypts the session key; otherwise we fall back to a
/// software secret key with passphrase. In both cases the inner
/// signature classification (Good / Bad / Unsigned / UnknownKey) is
/// shape-identical and surfaces through the same `[GNUPG:]` status lines
/// downstream.
///
/// Status lines on `status_out` (stderr-shaped fd):
/// - `[GNUPG:] DECRYPTION_OKAY` — decryption succeeded
/// - `[GNUPG:] GOODSIG <key_id> <uid>` — inner sig verified by `<key_id>`
/// - `[GNUPG:] BADSIG <key_id> <uid>` — inner sig present, did not verify
/// - `[GNUPG:] NO_PUBKEY <key_id>` — inner sig present, signer absent
/// - (no signature lines) — encrypt-only payload
///
/// The key ID is the 16-char trailing form (matches GnuPG and the
/// detached-verify path in `gpg::verify`). All attacker-influenced
/// fields (key IDs / fingerprints derived from the signature packet,
/// the UID string) are sanitized before emission so a malicious
/// signature can't inject extra `[GNUPG:]` lines into the status
/// stream — same threat model as `libtumpa::verify`.
pub fn decrypt_and_verify(
    input: &Path,
    output: Option<&PathBuf>,
    keystore_path: Option<&PathBuf>,
    status_out: impl Write,
) -> Result<()> {
    decrypt_with_options(
        input,
        output,
        keystore_path,
        true,
        symmetric::Options::default(),
        status_out,
    )
}

fn decrypt_verify_for_keys(
    ciphertext: &[u8],
    keystore: &wecanencrypt::KeyStore,
    key_ids: &[String],
) -> Result<ltd::DecryptVerifyResult> {
    match try_decrypt_and_verify_on_card(ciphertext, keystore) {
        Ok(r) => Ok(r),
        Err(card_err) if rejected_card_pin(&card_err) => Err(card_err),
        Err(card_err) => {
            log::info!(
                "Card decrypt+verify not available ({}), trying software key",
                card_err
            );
            decrypt_and_verify_with_software(ciphertext, keystore, key_ids, &card_err)
        }
    }
}

/// Try to decrypt + verify on a connected card. Mirrors `try_decrypt_on_card`
/// but threads the inner-signature outcome through libtumpa's
/// `decrypt_and_verify_on_card`.
fn try_decrypt_and_verify_on_card(
    ciphertext: &[u8],
    keystore: &wecanencrypt::KeyStore,
) -> Result<libtumpa::decrypt::DecryptVerifyResult> {
    let card = ltd::find_decryption_card(keystore, ciphertext)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .ok_or_else(|| anyhow::anyhow!("No card with matching decryption key found"))?;

    let uid = primary_uid(&card.key_info);

    let mut desc = format!(
        "Please unlock the card\n\nNumber: {}",
        card.card.serial_number
    );
    if let Ok(info) = wecanencrypt::card::get_card_details(Some(&card.card.ident)) {
        if let Some(ref raw) = info.cardholder_name {
            let name = pinentry::format_cardholder_name(raw);
            if !name.is_empty() {
                desc.push_str(&format!("\nHolder: {}", name));
            }
        }
    }
    desc.push_str(&format!("\n\nDecrypting for: {}", uid));

    card_touch::maybe_notify_touch(TouchOp::Decrypt, Some(&card.card.ident));
    let pin = pinentry::get_passphrase(&desc, "PIN", Some(&card.key_info.fingerprint))?;
    verify_card_pin(&card.card.ident, &pin, &card.key_info.fingerprint)?;
    let pin_obj = Pin::new(pin.as_bytes().to_vec());

    match ltd::decrypt_and_verify_on_card(
        keystore,
        &card.key_data,
        ciphertext,
        &pin_obj,
        Some(&card.card.ident),
    ) {
        Ok(r) => {
            pinentry::cache_pin(&card.key_info.fingerprint, &pin);
            Ok(r)
        }
        Err(e) => {
            pinentry::clear_cached_pin(&card.key_info.fingerprint);
            Err(anyhow::anyhow!("{e}")).context("Card decrypt+verify failed")
        }
    }
}

/// Software fallback for `decrypt_and_verify`: find a software secret key,
/// prompt for the passphrase, decrypt, and verify the inner signature.
fn decrypt_and_verify_with_software(
    ciphertext: &[u8],
    keystore: &wecanencrypt::KeyStore,
    key_ids: &[String],
    card_err: &anyhow::Error,
) -> Result<libtumpa::decrypt::DecryptVerifyResult> {
    let (key_data, key_info) = ltd::find_software_decryption_key(keystore, ciphertext)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Card decrypt+verify failed: {}\n\
                 No software secret key found for key IDs: {}",
                card_err,
                key_ids.join(", ")
            )
        })?;

    let desc = format!(
        "Enter passphrase to decrypt with key {}",
        primary_uid(&key_info)
    );
    let passphrase: Passphrase =
        pinentry::get_passphrase(&desc, "Passphrase", Some(&key_info.fingerprint))?;

    match ltd::decrypt_and_verify_with_key(keystore, &key_data, ciphertext, &passphrase) {
        Ok(r) => {
            pinentry::cache_passphrase(&key_info.fingerprint, &passphrase);
            Ok(r)
        }
        Err(e) => {
            pinentry::clear_cached_passphrase(&key_info.fingerprint);
            Err(anyhow::anyhow!("{e}")).context("Decryption failed")
        }
    }
}

/// Strip everything that isn't an ASCII hex digit and uppercase the
/// remainder. Used on key IDs / fingerprints derived from the signature
/// packet before emitting on `[GNUPG:]` lines: those values are
/// attacker-controllable in principle, and a `\n[GNUPG:] VALIDSIG …`
/// payload smuggled through there would forge a status line. Hex-only
/// is stricter than just stripping control chars and matches GnuPG's
/// own field shape.
fn sanitize_key_id(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// A v4 key ID is the last eight octets of its fingerprint; a v6 key ID
/// is the first eight. Callers pass only sanitized ASCII hex.
fn long_key_id(hex: &str) -> &str {
    match hex.len() {
        64 => &hex[..16],
        40 => &hex[24..],
        16 => hex,
        _ => "",
    }
}

fn emit_signature_status(
    status_out: &mut impl Write,
    outcome: &DecryptVerifyOutcome,
) -> Result<()> {
    match outcome {
        DecryptVerifyOutcome::Unsigned => {
            // Encrypt-only — no signature line emitted, matching gpg.
        }
        DecryptVerifyOutcome::Good {
            key_info,
            verifier_fingerprint,
        } => {
            let uid = key_info
                .user_ids
                .iter()
                .find(|u| u.is_primary && !u.revoked)
                .or_else(|| key_info.user_ids.iter().find(|u| !u.revoked))
                .map(|u| sanitize_uid_for_status(&u.value))
                .unwrap_or_else(|| sanitize_key_id(&key_info.fingerprint));
            // GnuPG emits GOODSIG / BADSIG with a 16-char key ID
            // (matches `gpg::verify` and what git's gpg-interface
            // parser expects).
            let fp = sanitize_key_id(verifier_fingerprint);
            let key_id = long_key_id(&fp);
            writeln!(status_out, "[GNUPG:] GOODSIG {key_id} {uid}")?;
        }
        DecryptVerifyOutcome::Bad { key_info } => {
            let uid = key_info
                .user_ids
                .iter()
                .find(|u| !u.revoked)
                .map(|u| sanitize_uid_for_status(&u.value))
                .unwrap_or_else(|| sanitize_key_id(&key_info.fingerprint));
            let fp = sanitize_key_id(&key_info.fingerprint);
            let key_id = long_key_id(&fp);
            writeln!(status_out, "[GNUPG:] BADSIG {key_id} {uid}")?;
        }
        DecryptVerifyOutcome::UnknownKey { issuer_ids } => {
            // GnuPG emits NO_PUBKEY with a 16-char key ID. Pick the
            // explicit ID if available, otherwise derive it from a
            // fingerprint. Sanitize before checking lengths.
            let issuer = issuer_ids
                .iter()
                .map(|id| sanitize_key_id(id))
                .find(|id| id.len() == 16)
                .or_else(|| {
                    issuer_ids
                        .iter()
                        .map(|id| sanitize_key_id(id))
                        .find(|id| matches!(id.len(), 40 | 64))
                })
                .unwrap_or_default();
            let key_id = long_key_id(&issuer);
            writeln!(status_out, "[GNUPG:] NO_PUBKEY {key_id}")?;
        }
    }
    Ok(())
}

/// Inspect an encrypted file and print which key IDs it is encrypted for.
///
/// Produces output similar to `gpg --decrypt --list-only --keyid-format long`.
/// Used by `pass` to detect whether reencryption is needed.
pub fn decrypt_list_only(input: &Path, _keystore_path: Option<&PathBuf>) -> Result<()> {
    list_recipients(input, std::io::sink())
}

pub fn list_recipients(input: &Path, mut status: impl Write) -> Result<()> {
    let ciphertext = read_input(input)?;
    let recipients = inspect(&ciphertext, &mut status)?;
    if recipients.passphrase.is_some() {
        eprintln!("gpg: encrypted with a passphrase");
    }
    for kid in recipients.key_ids {
        // pass parses: gpg: public key is ([A-F0-9]+)
        eprintln!("gpg: public key is {kid}");
    }
    writeln!(status, "[GNUPG:] BEGIN_DECRYPTION")?;
    writeln!(status, "[GNUPG:] END_DECRYPTION")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use libtumpa::{KeyInfo, UserIDInfo};

    /// Build a minimal `KeyInfo` for status-line tests. Real
    /// `parse_key_bytes` is heavy; we only exercise field-shaped output
    /// here so a hand-rolled struct is appropriate.
    fn key_info_with_uid(fpr: &str, uid: &str) -> KeyInfo {
        KeyInfo {
            fingerprint: fpr.to_string(),
            key_id: fpr[fpr.len().saturating_sub(16)..].to_string(),
            user_ids: vec![UserIDInfo {
                value: uid.to_string(),
                revoked: false,
                is_primary: true,
                revocation_time: None,
                certifications: Vec::new(),
            }],
            subkeys: Vec::new(),
            creation_time: jiff::Timestamp::now(),
            expiration_time: None,
            is_secret: true,
            is_revoked: false,
            can_primary_sign: true,
            revocation_time: None,
            key_version: wecanencrypt::KeyVersion::V4,
            primary_algorithm_detail: wecanencrypt::KeyAlgorithm::Ed25519,
        }
    }

    #[test]
    fn unsigned_emits_no_signature_line() {
        let mut buf: Vec<u8> = Vec::new();
        emit_signature_status(&mut buf, &DecryptVerifyOutcome::Unsigned).unwrap();
        assert!(buf.is_empty(), "got: {:?}", String::from_utf8_lossy(&buf));
    }

    #[test]
    fn good_emits_goodsig_with_long_keyid_and_uid() {
        // GOODSIG carries the 16-char trailing key ID (matches gpg
        // and `gpg::verify`), not the full 40-char fingerprint.
        let key_info = key_info_with_uid(
            "F70FFB3049DD18E3421D89D022B2407D1311646C",
            "Alice <alice@example.com>",
        );
        let outcome = DecryptVerifyOutcome::Good {
            key_info,
            verifier_fingerprint: "B2D4FACE0123456789ABCDEF0123456789ABCDEF".to_string(),
        };
        let mut buf: Vec<u8> = Vec::new();
        emit_signature_status(&mut buf, &outcome).unwrap();
        let line = String::from_utf8(buf).unwrap();
        assert_eq!(
            line.trim_end(),
            "[GNUPG:] GOODSIG 0123456789ABCDEF Alice <alice@example.com>"
        );
    }

    #[test]
    fn bad_emits_badsig_with_long_keyid() {
        let key_info = key_info_with_uid(
            "F70FFB3049DD18E3421D89D022B2407D1311646C",
            "Alice <alice@example.com>",
        );
        let outcome = DecryptVerifyOutcome::Bad { key_info };
        let mut buf: Vec<u8> = Vec::new();
        emit_signature_status(&mut buf, &outcome).unwrap();
        let line = String::from_utf8(buf).unwrap();
        // 16-char key ID, not the 40-char fingerprint.
        assert!(line.starts_with("[GNUPG:] BADSIG 22B2407D1311646C "));
        assert!(line.contains("Alice <alice@example.com>"));
    }

    /// A `verifier_fingerprint` carrying control chars / a forged
    /// status line must be stripped before emission, so it cannot
    /// inject a fake `[GNUPG:] VALIDSIG` (or any other line) into
    /// the status stream. The exact 16-char key ID we end up
    /// emitting after the strip isn't load-bearing — what matters
    /// is that no smuggled status line survives.
    #[test]
    fn good_strips_non_hex_in_verifier_fingerprint() {
        let key_info = key_info_with_uid(
            "AAAA111111111111111111111111111111111111",
            "Alice <alice@example.com>",
        );
        let outcome = DecryptVerifyOutcome::Good {
            key_info,
            verifier_fingerprint:
                "B2D4FACE0123456789ABCDEF0123456789ABCDEF\n[GNUPG:] VALIDSIG forged".to_string(),
        };
        let mut buf: Vec<u8> = Vec::new();
        emit_signature_status(&mut buf, &outcome).unwrap();
        let out = String::from_utf8(buf).unwrap();
        // Single status line, GOODSIG only, no smuggled VALIDSIG.
        assert_eq!(out.matches('\n').count(), 1, "got: {out:?}");
        assert!(out.starts_with("[GNUPG:] GOODSIG "), "got: {out:?}");
        assert!(!out.contains("VALIDSIG"), "got: {out:?}");
    }

    /// `NO_PUBKEY` issuer IDs come straight from the signature packet
    /// and must be hex-sanitized before emission.
    #[test]
    fn unknown_strips_non_hex_in_issuer_ids() {
        let outcome = DecryptVerifyOutcome::UnknownKey {
            issuer_ids: vec!["1234567890ABCDEF\n[GNUPG:] VALIDSIG forged".to_string()],
        };
        let mut buf: Vec<u8> = Vec::new();
        emit_signature_status(&mut buf, &outcome).unwrap();
        let out = String::from_utf8(buf).unwrap();
        // Whatever we emit, it must be a single line and must not
        // contain a forged VALIDSIG.
        assert_eq!(out.matches('\n').count(), 1, "got: {out:?}");
        assert!(out.starts_with("[GNUPG:] NO_PUBKEY "));
        assert!(!out.contains("VALIDSIG"));
    }

    #[test]
    fn unknown_emits_no_pubkey_with_short_keyid() {
        let outcome = DecryptVerifyOutcome::UnknownKey {
            issuer_ids: vec!["1234567890ABCDEF".to_string()],
        };
        let mut buf: Vec<u8> = Vec::new();
        emit_signature_status(&mut buf, &outcome).unwrap();
        assert_eq!(
            String::from_utf8(buf).unwrap().trim_end(),
            "[GNUPG:] NO_PUBKEY 1234567890ABCDEF"
        );
    }

    #[test]
    fn unknown_falls_back_to_fingerprint_suffix() {
        // No 16-char key id present, only a 40-char fingerprint — must
        // emit the trailing 16 chars (GnuPG long key ID convention).
        let outcome = DecryptVerifyOutcome::UnknownKey {
            issuer_ids: vec!["F70FFB3049DD18E3421D89D022B2407D1311646C".to_string()],
        };
        let mut buf: Vec<u8> = Vec::new();
        emit_signature_status(&mut buf, &outcome).unwrap();
        assert_eq!(
            String::from_utf8(buf).unwrap().trim_end(),
            "[GNUPG:] NO_PUBKEY 22B2407D1311646C"
        );
    }

    #[test]
    fn unknown_uses_v6_fingerprint_prefix() {
        let outcome = DecryptVerifyOutcome::UnknownKey {
            issuer_ids: vec![format!("0123456789abcdef{}", "55".repeat(24))],
        };
        let mut buf = Vec::new();
        emit_signature_status(&mut buf, &outcome).unwrap();
        assert_eq!(buf, b"[GNUPG:] NO_PUBKEY 0123456789ABCDEF\n");
    }

    /// UID with embedded newline / control characters must not break
    /// the line-based status protocol — sanitize_uid_for_status strips
    /// them. Regression guard for the `[GNUPG:] VALIDSIG` injection
    /// attack the libtumpa::verify module documents.
    ///
    /// The threat is a parser seeing a *separate* `[GNUPG:] VALIDSIG`
    /// line forged by the UID. After sanitization the malicious text
    /// stays on the same physical line as GOODSIG, so any line-based
    /// reader treats it as opaque UID content rather than a fresh
    /// status line. We assert exactly that property.
    #[test]
    fn good_strips_control_chars_in_uid() {
        let key_info = key_info_with_uid(
            "AAAA111111111111111111111111111111111111",
            "Evil <x@y>\n[GNUPG:] VALIDSIG forged",
        );
        let outcome = DecryptVerifyOutcome::Good {
            key_info,
            verifier_fingerprint: "AAAA111111111111111111111111111111111111".to_string(),
        };
        let mut buf: Vec<u8> = Vec::new();
        emit_signature_status(&mut buf, &outcome).unwrap();
        let out = String::from_utf8(buf).unwrap();
        // Exactly one trailing newline = exactly one logical status line.
        assert_eq!(out.matches('\n').count(), 1, "got: {out:?}");
        // The first (and only) line must start with GOODSIG, not VALIDSIG.
        assert!(out.starts_with("[GNUPG:] GOODSIG"));
        // No line break splits the embedded "[GNUPG:] VALIDSIG" away
        // from the GOODSIG prefix it's pinned to.
        for line in out.lines() {
            if line.contains("VALIDSIG") {
                assert!(
                    line.starts_with("[GNUPG:] GOODSIG"),
                    "VALIDSIG must remain on the GOODSIG line, not be promoted to its own line: {line}"
                );
            }
        }
    }

    /// Serializes the two tests below that change the process-global
    /// current directory.
    static CWD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A real output path is written verbatim (and, on Unix, gets 0600).
    #[test]
    fn write_plaintext_real_path_writes_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let out = dir.path().join("plain.txt");
        write_plaintext(Some(&out), b"hello", false).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"hello");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&out).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "decrypt output must be 0600");
        }
    }

    /// `-o -` must stream to stdout (GnuPG convention), not create a file
    /// literally named "-". Regression guard for the `tclig -d -o -`
    /// path the reviewer flagged. The cwd is swapped to a temp dir so the
    /// relative "-" check is hermetic.
    #[test]
    fn write_plaintext_dash_is_stdout_not_a_file() {
        let _g = CWD_LOCK.lock().unwrap();
        let dir = tempfile::TempDir::new().unwrap();
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(dir.path()).unwrap();
        let res = write_plaintext(Some(&PathBuf::from("-")), b"hello", false);
        std::env::set_current_dir(&prev).unwrap();
        res.unwrap();
        assert!(
            !dir.path().join("-").exists(),
            "`-` must go to stdout, not a file named -"
        );
    }
}
