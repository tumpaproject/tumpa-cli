//! Keystore access and key selection for CLI operations.

use std::cmp::Reverse;
use std::path::PathBuf;

use anyhow::{Context, Result};
use pgp::composed::{Deserializable, SignedSecretKey};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, SecretParams};
use wecanencrypt::{KeyInfo, KeyStore, SubkeyInfo};
use zeroize::Zeroizing;

pub fn open_keystore(path: Option<&PathBuf>) -> Result<KeyStore> {
    libtumpa::store::open_keystore(path.map(|p| p.as_path()))
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("Failed to open keystore")
}

pub fn resolve_signer(store: &KeyStore, id: &str) -> Result<(Vec<u8>, KeyInfo)> {
    libtumpa::store::resolve_signer(store, id).map_err(|e| anyhow::anyhow!("{e}"))
}

/// Give libtumpa a public certificate for card-only signing. It uses
/// `is_secret` to decide whether to request a software passphrase.
pub fn resolve_for_signing(store: &KeyStore, id: &str) -> Result<(Zeroizing<Vec<u8>>, KeyInfo)> {
    let (data, mut info) = resolve_signer(store, id)?;
    let data = Zeroizing::new(data);
    ensure_key_usable_for_signing(&info)?;
    if !info.is_secret {
        return Ok((data, info));
    }

    let (key, _) = SignedSecretKey::from_reader_single(data.as_slice())?;
    // Match wecanencrypt's choice: newest valid secret signing subkey
    // (first in packet order on ties), then the signing-capable primary.
    let signing = wecanencrypt::get_available_signing_subkeys(&data)?;
    let subkey = key
        .secret_subkeys
        .iter()
        .filter(|sk| {
            let fp = hex::encode_upper(sk.key.fingerprint().as_bytes());
            signing.iter().any(|s| s.fingerprint == fp)
        })
        .min_by_key(|sk| Reverse(sk.key.created_at()));
    let params = match subkey {
        Some(sk) => Some(sk.key.secret_params()),
        None if info.can_primary_sign => Some(key.primary_key.secret_params()),
        None => None,
    };
    // GnuPG's offline and divert-to-card stubs have S2K metadata but
    // no encrypted secret bytes to unlock.
    match params {
        Some(SecretParams::Plain(_)) => return Ok((data, info)),
        Some(params @ SecretParams::Encrypted(p))
            if !crate::keystore::is_gnu_stub(params) && !p.data().is_empty() =>
        {
            return Ok((data, info));
        }
        _ => {}
    }
    info.is_secret = false;
    Ok((Zeroizing::new(key.to_public_key().to_bytes()?), info))
}

pub fn extract_issuer_ids(sig: &pgp::packet::SignatureConfig) -> Vec<String> {
    libtumpa::store::extract_issuer_ids(sig)
}

pub fn resolve_from_issuer_ids(
    store: &KeyStore,
    issuer_ids: &[String],
) -> Result<Option<(Vec<u8>, KeyInfo)>> {
    libtumpa::store::resolve_from_issuer_ids(store, issuer_ids).map_err(|e| anyhow::anyhow!("{e}"))
}

pub fn key_is_expired(key_info: &KeyInfo) -> bool {
    libtumpa::store::key_is_expired(key_info)
}

pub fn subkey_is_expired(subkey: &SubkeyInfo) -> bool {
    libtumpa::store::subkey_is_expired(subkey)
}

pub fn ensure_key_usable_for_signing(key_info: &KeyInfo) -> Result<()> {
    libtumpa::store::ensure_key_usable_for_signing(key_info).map_err(|e| anyhow::anyhow!("{e}"))
}

pub fn ensure_key_usable_for_encryption(key_info: &KeyInfo) -> Result<()> {
    libtumpa::store::ensure_key_usable_for_encryption(key_info).map_err(|e| anyhow::anyhow!("{e}"))
}
