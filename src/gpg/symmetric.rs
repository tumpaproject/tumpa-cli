//! Passphrase recipients in OpenPGP messages. These have a symmetric-key encrypted
//! session key (SKESK) and do not require a key database or an agent.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use libtumpa::decrypt::{DecryptVerifyOutcome, DecryptVerifyResult};
use libtumpa::verify::{verify_detached, VerifyOutcome};
use pgp::composed::{
    decrypt_session_key_with_password, DecryptionOptions, Edata, Esk, Message, MessageBuilder,
    PlainSessionKey, TheRing,
};
use pgp::crypto::{hash::HashAlgorithm, sym::SymmetricKeyAlgorithm};
use pgp::packet::{
    PacketTrait, ProtectedDataConfig, PublicKeyEncryptedSessionKey, SymEncryptedProtectedDataConfig,
};
use pgp::types::{Password, StringToKey};
use zeroize::Zeroizing;

use super::io::{default_output, write_output};
use crate::{cli::is_stdio, pinentry, store};

#[derive(Default)]
pub struct Options {
    pub passphrase: Option<Zeroizing<Vec<u8>>>,
    pub batch: bool,
    pub overwrite: bool,
}

impl Options {
    fn password(&self, encrypting: bool, mut status: impl Write) -> Result<Password> {
        let value = if let Some(value) = &self.passphrase {
            Password::from(value.as_slice())
        } else if let Ok(value) = std::env::var("TUMPA_PASSPHRASE") {
            Password::Static(Zeroizing::new(value.into_bytes()))
        } else if self.batch {
            writeln!(status, "[GNUPG:] MISSING_PASSPHRASE")?;
            anyhow::bail!("No symmetric passphrase supplied in batch mode");
        } else {
            let description = if encrypting {
                "Enter a passphrase to encrypt this message"
            } else {
                "Enter the passphrase to decrypt this message"
            };
            // No fingerprint: never look up or cache a message password.
            let first = pinentry::get_passphrase(description, "Passphrase", None)?;
            if encrypting {
                let second = pinentry::get_passphrase(
                    "Repeat the passphrase to confirm encryption",
                    "Repeat passphrase",
                    None,
                )?;
                ensure!(first == second, "Passphrases do not match");
            }
            Password::from(first.as_str())
        };
        if value.read().is_empty() {
            writeln!(status, "[GNUPG:] MISSING_PASSPHRASE")?;
            anyhow::bail!("Empty symmetric passphrase");
        }
        Ok(value)
    }
}

fn need_passphrase(
    mut status: impl Write,
    cipher: SymmetricKeyAlgorithm,
    s2k: &StringToKey,
) -> Result<()> {
    let hash = match s2k {
        StringToKey::Simple { hash_alg }
        | StringToKey::Salted { hash_alg, .. }
        | StringToKey::IteratedAndSalted { hash_alg, .. } => u8::from(*hash_alg),
        _ => 0,
    };
    writeln!(
        status,
        "[GNUPG:] NEED_PASSPHRASE_SYM {} {} {hash}",
        u8::from(cipher),
        s2k.id()
    )?;
    Ok(())
}

pub fn encrypt(
    input: &Path,
    output: Option<&Path>,
    armor: bool,
    options: Options,
    mut status: impl Write,
) -> Result<()> {
    let reader: Box<dyn Read> = if is_stdio(input) {
        Box::new(io::stdin().lock())
    } else {
        Box::new(std::fs::File::open(input).with_context(|| format!("Cannot open {input:?}"))?)
    };
    let default = default_output(input, if armor { ".asc" } else { ".gpg" });
    // SEIPDv1 is the interoperable integrity-protected format for GnuPG 2.x.
    // Use a fresh salt and the maximum encoded iterated S2K count.
    write_output(output.unwrap_or(&default), options.overwrite, |out| {
        let cipher = SymmetricKeyAlgorithm::AES256;
        let mut rng = rand::rng();
        let s2k = StringToKey::new_iterated(&mut rng, HashAlgorithm::Sha512, u8::MAX);
        need_passphrase(&mut status, cipher, &s2k)?;
        let password = options.password(true, &mut status)?;
        // Keep the source path out of the OpenPGP literal data.
        let mut builder = MessageBuilder::from_reader("", reader).seipd_v1(&mut rng, cipher);
        builder.encrypt_with_password(s2k, &password)?;
        writeln!(status, "[GNUPG:] BEGIN_ENCRYPTION 2 {}", u8::from(cipher))?;
        if armor {
            builder.to_armored_writer(&mut rng, Default::default(), out)?;
        } else {
            builder.to_writer(&mut rng, out)?;
        }
        Ok(())
    })?;
    writeln!(status, "[GNUPG:] END_ENCRYPTION")?;
    Ok(())
}

pub(super) struct PasswordRecipient {
    wrapping_cipher: SymmetricKeyAlgorithm,
    s2k: StringToKey,
    protection: ProtectedDataConfig,
}

pub(super) struct Recipients<'a> {
    pub key_ids: Vec<String>,
    pub passphrase: Option<PasswordRecipient>,
    pub message: Message<'a>,
}

/// Inspect both kinds of recipient in the same envelope before prompting.
pub(super) fn inspect(ciphertext: &[u8]) -> Result<Recipients<'_>> {
    let (message, _) =
        Message::from_reader(ciphertext).map_err(|_| anyhow::anyhow!("Invalid OpenPGP message"))?;
    let Message::Encrypted { esk, edata, .. } = &message else {
        anyhow::bail!("Expected an encrypted OpenPGP message");
    };
    let mut key_ids = Vec::new();
    let mut password = None;
    for recipient in esk {
        match recipient {
            Esk::PublicKeyEncryptedSessionKey(PublicKeyEncryptedSessionKey::V3 { id, .. }) => {
                key_ids.push(hex::encode_upper(id))
            }
            Esk::PublicKeyEncryptedSessionKey(PublicKeyEncryptedSessionKey::V6 {
                fingerprint: Some(fp),
                ..
            }) => key_ids.push(hex::encode_upper(fp.as_bytes())),
            Esk::SymKeyEncryptedSessionKey(k) if password.is_none() => {
                password = k.sym_algorithm().zip(k.s2k())
            }
            _ => {}
        }
    }
    let Some((wrapping_cipher, s2k)) = password else {
        ensure!(
            !key_ids.is_empty(),
            "No supported symmetric session key or public-key recipient found"
        );
        return Ok(Recipients {
            key_ids,
            passphrase: None,
            message,
        });
    };
    let protection = match edata {
        Edata::SymEncryptedProtectedData { reader } | Edata::GnupgAeadData { reader } => {
            reader.config().clone()
        }
        Edata::SymEncryptedData { .. } => anyhow::bail!("Message lacks integrity protection"),
    };
    let recipient = PasswordRecipient {
        wrapping_cipher,
        s2k: s2k.clone(),
        protection,
    };
    Ok(Recipients {
        key_ids,
        passphrase: Some(recipient),
        message,
    })
}

pub(super) fn decrypt(
    message: Message<'_>,
    recipient: PasswordRecipient,
    options: &Options,
    verify: bool,
    keystore_path: Option<&PathBuf>,
    mut status: impl Write,
) -> Result<DecryptVerifyResult> {
    need_passphrase(&mut status, recipient.wrapping_cipher, &recipient.s2k)?;
    let password = options.password(false, &mut status)?;
    writeln!(status, "[GNUPG:] BEGIN_DECRYPTION")?;
    // A v4 SKESK can wrap a session key for a different payload cipher.
    // Unwrap once and let rPGP check that all recovered keys agree.
    let Message::Encrypted { esk, .. } = &message else {
        anyhow::bail!("Expected an encrypted OpenPGP message");
    };
    let session_keys: Vec<_> = esk
        .iter()
        .filter_map(|recipient| match recipient {
            Esk::SymKeyEncryptedSessionKey(k) => {
                decrypt_session_key_with_password(k, &password).ok()
            }
            _ => None,
        })
        .collect();
    let session_cipher = session_keys
        .first()
        .and_then(PlainSessionKey::sym_algorithm);
    // Keep rPGP's default check-first integrity protection. Drain into a
    // private buffer so even a late read error cannot publish plaintext.
    // Also accept GnuPG 2.4's authenticated OCB format (--force-aead).
    let ring = TheRing {
        session_keys,
        decrypt_options: DecryptionOptions::new().enable_gnupg_aead(),
        ..Default::default()
    };
    let mut decrypted = message
        .decrypt_the_ring(ring, false)
        .and_then(|(msg, _)| msg.decompress())
        .map_err(|_| anyhow::anyhow!("Symmetric decryption failed"))?;
    let (mdc, cipher, aead) = match recipient.protection {
        ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V1) => {
            (2, session_cipher.context("Missing session key cipher")?, 0)
        }
        ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V2 {
            sym_alg, aead, ..
        }) => (0, sym_alg, u8::from(aead)),
        ProtectedDataConfig::GnupgAead(config) => (0, config.sym_alg, u8::from(config.aead)),
    };
    writeln!(
        status,
        "[GNUPG:] DECRYPTION_INFO {mdc} {} {aead}",
        u8::from(cipher)
    )?;
    let header = decrypted
        .literal_data_header()?
        .context("Expected literal data")?;
    let mode = u8::from(header.mode());
    let created = header.created().as_secs();
    // Filenames are untrusted metadata. Never use them as output paths
    // or let them create another line on the status descriptor.
    let mut filename = String::new();
    for &byte in header.file_name() {
        if byte.is_ascii_graphic() && byte != b'%' {
            filename.push(char::from(byte));
        } else {
            use std::fmt::Write;
            write!(filename, "%{byte:02X}")?;
        }
    }
    let mut plaintext = Zeroizing::new(Vec::new());
    decrypted
        .read_to_end(&mut plaintext)
        .map_err(|_| anyhow::anyhow!("Symmetric decryption failed"))?;
    let outcome = if verify && decrypted.is_signed() {
        verify_signature(
            &decrypted,
            &plaintext,
            &store::open_keystore(keystore_path)?,
        )?
    } else {
        DecryptVerifyOutcome::Unsigned
    };
    // The signature covers the canonical bytes. Convert only for local
    // output, after verification, and leave binary literal packets intact.
    #[cfg(unix)]
    if matches!(mode, b't' | b'u') {
        localize_text(&mut plaintext);
    }
    writeln!(status, "[GNUPG:] PLAINTEXT {mode:02X} {created} {filename}")?;
    writeln!(status, "[GNUPG:] PLAINTEXT_LENGTH {}", plaintext.len())?;
    Ok(DecryptVerifyResult { plaintext, outcome })
}

/// The inner signature covers the literal data. Reuse libtumpa's issuer
/// resolution, signature verification and revocation checks.
pub(super) fn verify_signature(
    message: &Message<'_>,
    plaintext: &[u8],
    store: &wecanencrypt::KeyStore,
) -> Result<DecryptVerifyOutcome> {
    let Message::Signed { reader, .. } = message else {
        return Ok(DecryptVerifyOutcome::Unsigned);
    };
    ensure!(
        reader.num_signatures()? == 1,
        "Expected one inner signature"
    );
    let mut signature = Vec::new();
    reader
        .signature(0)?
        .context("Missing inner signature")?
        .to_writer_with_header(&mut signature)?;
    let outcome =
        verify_detached(store, plaintext, &signature).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(match outcome {
        VerifyOutcome::Good {
            key_info,
            verifier_fingerprint,
        } => DecryptVerifyOutcome::Good {
            key_info,
            verifier_fingerprint,
        },
        VerifyOutcome::Bad { key_info } => DecryptVerifyOutcome::Bad { key_info },
        VerifyOutcome::UnknownKey { key_id } => DecryptVerifyOutcome::UnknownKey {
            issuer_ids: vec![key_id],
        },
    })
}

#[cfg(unix)]
fn localize_text(data: &mut Vec<u8>) {
    let mut out = 0;
    for i in 0..data.len() {
        if data[i] == b'\r' && data.get(i + 1) == Some(&b'\n') {
            continue;
        }
        data[out] = data[i];
        out += 1;
    }
    data.truncate(out);
}

#[cfg(unix)]
#[test]
fn text_conversion_only_removes_cr_before_lf() {
    let mut data = b"one\r\ntwo\nthree\r\r\n\xff\r".to_vec();
    localize_text(&mut data);
    assert_eq!(data, b"one\ntwo\nthree\r\n\xff\r");
}
