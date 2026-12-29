//! Routes SSH requests to the matching card, keystore entry or disk key.
//!
//! Each client receives a backend clone. Sessions share the reader registry
//! and credential cache. Blocking tasks keep PC/SC, pinentry and disk I/O
//! off the runtime workers handling other clients.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use sha2::Digest;
use ssh_agent_lib::agent::Session;
use ssh_agent_lib::error::AgentError;
use ssh_agent_lib::proto::{Extension, Identity, PublicCredential, SignRequest};
use ssh_key::public::KeyData;
use ssh_key::{Algorithm, Signature};

use crate::cache::CredentialCache;
use crate::pinentry;
use crate::ssh::cards::{Cards, Key, OpenPgp, Reader};
use crate::ssh::disk_keys::{self, DiskKey};
use crate::ssh::piv;
use crate::store;

/// SSH identities from OpenPGP, selected PIV slots, and OpenSSH files.
///
/// Discovery runs on demand. Cloning the backend preserves the per-reader
/// operation locks, including while another client waits for a touch.
#[derive(Clone)]
pub struct TumpaBackend {
    keystore_path: Option<PathBuf>,
    cache: Arc<Mutex<CredentialCache>>,
    cards: Arc<Cards>,
}

impl TumpaBackend {
    /// Creates an SSH backend with a private cache and PIV disabled.
    pub fn new(keystore_path: Option<PathBuf>) -> Self {
        Self::with_cache(keystore_path, Arc::new(Mutex::new(CredentialCache::new())))
    }

    /// Creates a backend with a shared credential cache and PIV disabled.
    pub fn with_cache(keystore_path: Option<PathBuf>, cache: Arc<Mutex<CredentialCache>>) -> Self {
        Self::with_cache_and_piv(keystore_path, cache, Vec::new())
    }

    /// Builds the backend after the listener has enforced the PIV transport rules.
    pub(crate) fn with_cache_and_piv(
        keystore_path: Option<PathBuf>,
        cache: Arc<Mutex<CredentialCache>>,
        piv_keys: Vec<piv::Selection>,
    ) -> Self {
        log_pinentry_at_startup();
        Self {
            keystore_path,
            cache,
            cards: Arc::new(Cards::new(piv_keys)),
        }
    }

    /// A missing PC/SC service must leave unrelated software keys usable.
    /// The caller still enforces PIV reservations on an empty result.
    fn card_targets(&self, requested: Option<&KeyData>) -> Vec<(Arc<Reader>, Key)> {
        self.cards
            .targets(self.keystore_path.as_ref(), &self.cache, requested)
            .unwrap_or_else(|e| {
                log::warn!("SSH card discovery: {e:#}");
                Vec::new()
            })
    }

    fn scan_disk_keys(&self) -> Vec<DiskKey> {
        disk_keys::ssh_dir()
            .map(|dir| disk_keys::scan(&dir))
            .unwrap_or_default()
    }
}

#[ssh_agent_lib::async_trait]
impl Session for TumpaBackend {
    async fn extension(&mut self, _extension: Extension) -> Result<Option<Extension>, AgentError> {
        Ok(None)
    }

    async fn request_identities(&mut self) -> Result<Vec<Identity>, AgentError> {
        let backend = self.clone();
        tokio::task::spawn_blocking(move || backend.identities())
            .await
            .map_err(AgentError::other)
    }

    async fn sign(&mut self, request: SignRequest) -> Result<Signature, AgentError> {
        let backend = self.clone();
        tokio::task::spawn_blocking(move || backend.sign_request(request))
            .await
            .map_err(AgentError::other)?
    }
}

impl TumpaBackend {
    fn identities(&self) -> Vec<Identity> {
        let cards = self.card_targets(None);
        let mut identities = Vec::new();

        // Software key identities from keystore
        if let Ok(keystore) = store::open_keystore(self.keystore_path.as_ref()) {
            if let Ok(secret_keys) = keystore.list_secret_keys() {
                for key_info in &secret_keys {
                    if key_info.is_revoked {
                        continue;
                    }

                    let has_auth = key_info.subkeys.iter().any(|sk| {
                        matches!(sk.key_type, wecanencrypt::KeyType::Authentication)
                            && !sk.is_revoked
                    });
                    if !has_auth {
                        continue;
                    }

                    if let Ok(key_data) = keystore.export_key(&key_info.fingerprint) {
                        if let Ok(ssh_pubkey) = wecanencrypt::get_ssh_pubkey(
                            &key_data,
                            Some(
                                key_info
                                    .user_ids
                                    .first()
                                    .map(|u| u.value.as_str())
                                    .unwrap_or(&key_info.fingerprint),
                            ),
                        ) {
                            if let Ok(parsed_pubkey) = parse_ssh_pubkey_line(&ssh_pubkey) {
                                let comment = key_info
                                    .user_ids
                                    .first()
                                    .map(|u| u.value.clone())
                                    .unwrap_or_else(|| key_info.fingerprint.clone());
                                identities.push(Identity {
                                    credential: parsed_pubkey.into(),
                                    comment,
                                });
                            }
                        }
                    }
                }
            }
        }

        // On-disk OpenSSH keys from ~/.ssh (rescanned every call so
        // newly created keys appear without restarting the agent)
        for disk_key in self.scan_disk_keys() {
            identities.push(Identity {
                credential: disk_key.public.into(),
                comment: disk_key.comment,
            });
        }

        let mut seen = HashSet::new();
        let software = identities
            .into_iter()
            .filter(|id| !self.cards.piv.reserves(id.credential.key_data()));
        let identities: Vec<_> = cards
            .into_iter()
            .map(|(_, key)| key.identity())
            .chain(software)
            .filter(|id| seen.insert(id.credential.key_data().clone()))
            .collect();
        log::info!("Returning {} identities", identities.len());
        identities
    }

    /// Resolves the reader before signing, including for direct requests
    /// that arrive without an earlier identity listing.
    ///
    /// Once dispatched, a card result is final. Retrying on another reader
    /// or in software could repeat an operation after a timeout or cancel.
    fn sign_request(&self, request: SignRequest) -> Result<Signature, AgentError> {
        // The agent advertises plain keys only. Do not silently treat an
        // SSH certificate as a request for its underlying key.
        let PublicCredential::Key(pubkey) = &request.credential else {
            return Err(AgentError::Failure);
        };
        log::debug!("sign request for pubkey {:?}", pubkey.algorithm());

        let reserved = self.cards.piv.reserves(pubkey);
        if reserved
            && (request.flags != 0
                || !matches!(
                    pubkey,
                    KeyData::Ecdsa(ssh_key::public::EcdsaPublicKey::NistP256(_))
                ))
        {
            log::error!("PIV requires an ECDSA P-256 key and zero SSH signature flags");
            return Err(AgentError::Failure);
        }

        let target = self
            .card_targets(Some(pubkey))
            .into_iter()
            .find(|(_, key)| key.identity().credential == request.credential);
        if let Some((reader, key)) = target {
            let mut connection = reader.operation.lock().map_err(|_| AgentError::Failure)?;
            return match key {
                Key::Piv(key) => connection
                    .sign(&reader.name, &key, &request.data)
                    .map_err(|e| {
                        log::error!("PIV signing failed: {:#}", piv::pcsc_error(e));
                        AgentError::Failure
                    }),
                Key::OpenPgp(key, _) => {
                    *connection = piv::Connection::default();
                    self.sign_with_card(&reader, &key, &request)
                }
            };
        }
        // A selected fingerprint belongs exclusively to PIV, even while absent.
        if reserved {
            log::error!("Selected PIV key unavailable; check the token, slot and reader access");
            return Err(AgentError::Failure);
        }

        // No card match — try software keys from keystore
        if let Ok(keystore) = store::open_keystore(self.keystore_path.as_ref()) {
            if let Ok(secret_keys) = keystore.list_secret_keys() {
                for key_info in &secret_keys {
                    if key_info.is_revoked {
                        continue;
                    }
                    if let Ok(key_data) = keystore.export_key(&key_info.fingerprint) {
                        let comment = key_info
                            .user_ids
                            .first()
                            .map(|u| u.value.as_str())
                            .unwrap_or(&key_info.fingerprint);
                        if let Ok(ssh_pubkey_line) =
                            wecanencrypt::get_ssh_pubkey(&key_data, Some(comment))
                        {
                            if let Ok(parsed_pubkey) = parse_ssh_pubkey_line(&ssh_pubkey_line) {
                                if &parsed_pubkey == pubkey {
                                    return self.sign_with_software_key(
                                        &key_data,
                                        &key_info.fingerprint,
                                        comment,
                                        &request,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        // No keystore match -- try on-disk OpenSSH keys from ~/.ssh
        if let Some(disk_key) = self
            .scan_disk_keys()
            .into_iter()
            .find(|k| &k.public == pubkey)
        {
            return self.sign_with_disk_key(&disk_key, &request);
        }

        log::debug!("No matching key found for sign request");
        Err(AgentError::Failure)
    }
}

impl TumpaBackend {
    /// Sign an SSH authentication request using a hardware OpenPGP card.
    ///
    /// Only prompt again when the card reports remaining attempts. An
    /// environment PIN cannot change between attempts. Other errors make
    /// the slot uncertain, so discard the snapshot and its cached PIN.
    fn sign_with_card(
        &self,
        reader: &Reader,
        key: &OpenPgp,
        request: &SignRequest,
    ) -> Result<Signature, AgentError> {
        use openpgp_card::ocard::StatusBytes;
        let card_ident = key.ident.as_str();

        const MAX_PIN_RETRIES: u32 = 3;
        let sign_data = prepare_sign_data(request).ok_or(AgentError::Failure)?;

        for attempt in 0..MAX_PIN_RETRIES {
            let pin = if attempt == 0 {
                let cached = {
                    let cache = self.cache.lock().map_err(|_| AgentError::Failure)?;
                    cache.get(card_ident).cloned()
                };
                match cached {
                    Some(p) => p,
                    None => {
                        let holder = key
                            .holder
                            .as_deref()
                            .map(pinentry::format_cardholder_name)
                            .filter(|n| !n.is_empty());
                        let desc = if let Some(name) = holder {
                            format!("Please unlock the card\n\n{}\n\nSSH authentication", name)
                        } else {
                            "Please unlock the card\n\nSSH authentication".to_string()
                        };
                        pinentry::get_passphrase(&desc, "PIN", None).map_err(|e| {
                            log::error!("Failed to get card PIN: {}", e);
                            AgentError::Failure
                        })?
                    }
                }
            } else {
                let desc = format!(
                    "Wrong PIN for card {} (attempt {}/{}). Try again",
                    card_ident,
                    attempt + 1,
                    MAX_PIN_RETRIES
                );
                pinentry::get_passphrase(&desc, "PIN", None).map_err(|e| {
                    log::error!("Failed to get card PIN: {}", e);
                    AgentError::Failure
                })?
            };

            match key.authenticate(&reader.name, &pin, &sign_data.algorithm, &sign_data.data) {
                Ok(raw_sig) => {
                    let signature =
                        self.card_sig_to_ssh(request.credential.key_data(), &raw_sig, &sign_data)?;
                    if let Err(e) = reader.remember_pin(key, pin, &self.cache) {
                        log::warn!("Cannot cache OpenPGP PIN: {e:#}");
                    }
                    return Ok(signature);
                }
                Err(e) => {
                    log::error!("OpenPGP authentication failed: {e:#}");
                    if let Some(openpgp_card::Error::CardStatus(StatusBytes::PasswordNotChecked(
                        remaining,
                    ))) = e.downcast_ref()
                    {
                        self.cache
                            .lock()
                            .map_err(|_| AgentError::Failure)?
                            .remove(card_ident);
                        if *remaining == 0 || std::env::var_os("TUMPA_PASSPHRASE").is_some() {
                            break;
                        }
                    } else {
                        reader
                            .clear_openpgp(&self.cache)
                            .map_err(|_| AgentError::Failure)?;
                        break;
                    }
                }
            }
        }

        Err(AgentError::Failure)
    }

    /// Convert raw card signature bytes to an SSH `Signature`.
    fn card_sig_to_ssh(
        &self,
        pubkey: &KeyData,
        raw_sig: &[u8],
        sign_data: &SignData,
    ) -> Result<Signature, AgentError> {
        match pubkey {
            KeyData::Ed25519(_) => {
                Signature::new(Algorithm::Ed25519, raw_sig.to_vec()).map_err(AgentError::other)
            }
            KeyData::Rsa(_) => Signature::new(sign_data.algorithm.clone(), raw_sig.to_vec())
                .map_err(AgentError::other),
            KeyData::Ecdsa(ecdsa) => {
                let (curve, field_size) = match ecdsa {
                    ssh_key::public::EcdsaPublicKey::NistP256(_) => {
                        (ssh_key::EcdsaCurve::NistP256, 32)
                    }
                    ssh_key::public::EcdsaPublicKey::NistP384(_) => {
                        (ssh_key::EcdsaCurve::NistP384, 48)
                    }
                    ssh_key::public::EcdsaPublicKey::NistP521(_) => {
                        (ssh_key::EcdsaCurve::NistP521, 66)
                    }
                };

                let len = raw_sig.len();
                let r = &raw_sig[0..len / 2];
                let r = &r[r.len().saturating_sub(field_size)..];
                let s = &raw_sig[len / 2..];
                let s = &s[s.len().saturating_sub(field_size)..];

                ecdsa_signature(curve, r, s)
            }
            _ => {
                log::error!("Unsupported key type for card signing");
                Err(AgentError::Failure)
            }
        }
    }

    fn sign_with_software_key(
        &self,
        key_data: &[u8],
        fingerprint: &str,
        key_description: &str,
        request: &SignRequest,
    ) -> Result<Signature, AgentError> {
        let sign_data = prepare_sign_data(request).ok_or(AgentError::Failure)?;
        let passphrase = {
            let cache = self.cache.lock().map_err(|_| AgentError::Failure)?;
            cache.get(fingerprint).cloned()
        };

        let prompted = passphrase.is_none();
        let passphrase = match passphrase {
            Some(p) => p,
            None => {
                let desc = format!("Enter passphrase for SSH key {}", key_description);
                pinentry::get_passphrase(&desc, "Passphrase", None).map_err(|e| {
                    log::error!("Failed to get passphrase: {}", e);
                    AgentError::Failure
                })?
            }
        };

        let result =
            wecanencrypt::ssh_sign_raw(key_data, &sign_data.data, &passphrase, sign_data.hash_alg)
                .map_err(|e| {
                    log::error!("SSH signing failed: {}", e);
                    if let Ok(mut cache) = self.cache.lock() {
                        cache.remove(fingerprint);
                    }
                    AgentError::Failure
                })?;

        let signature = match result {
            wecanencrypt::SshSignResult::Ed25519(sig_bytes) => {
                Signature::new(Algorithm::Ed25519, sig_bytes).map_err(AgentError::other)
            }
            wecanencrypt::SshSignResult::Ecdsa { curve, r, s } => {
                let ssh_curve = match curve.as_str() {
                    "nistp256" => ssh_key::EcdsaCurve::NistP256,
                    "nistp384" => ssh_key::EcdsaCurve::NistP384,
                    "nistp521" => ssh_key::EcdsaCurve::NistP521,
                    _ => return Err(AgentError::Failure),
                };

                ecdsa_signature(ssh_curve, &r, &s)
            }
            wecanencrypt::SshSignResult::Rsa(sig_bytes) => {
                Signature::new(sign_data.algorithm, sig_bytes).map_err(AgentError::other)
            }
        }?;
        if prompted {
            let mut cache = self.cache.lock().map_err(|_| AgentError::Failure)?;
            cache.store(fingerprint, passphrase);
        }
        Ok(signature)
    }
}

impl TumpaBackend {
    /// Sign an SSH request with an on-disk OpenSSH key (e.g. from ~/.ssh).
    ///
    /// The key file is re-read at sign time, with the same
    /// regular-file and size guards as scanning (the file can change
    /// between scan and sign). Encrypted keys are unlocked with the
    /// cached passphrase when available; otherwise pinentry prompts
    /// (up to 3 attempts) and the passphrase is cached only after a
    /// successful decrypt.
    fn sign_with_disk_key(
        &self,
        disk_key: &DiskKey,
        request: &SignRequest,
    ) -> Result<Signature, AgentError> {
        log::info!("Signing with on-disk key {}", disk_key.path.display());

        let key = disk_keys::read_private_key(&disk_key.path).map_err(|e| {
            log::error!("Failed to read {}: {}", disk_key.path.display(), e);
            AgentError::Failure
        })?;

        // The file can change between scan and sign; a swapped key
        // must fail fast here, not after prompting for a passphrase
        // or handing the client a signature it will reject. The
        // public half of an encrypted key is cleartext, so the check
        // works before any decrypt.
        if key.public_key().key_data() != request.credential.key_data() {
            log::error!(
                "{} no longer matches the requested public key",
                disk_key.path.display()
            );
            return Err(AgentError::Failure);
        }

        let key = if key.is_encrypted() {
            Self::decrypt_disk_key(&self.cache, disk_key, &key)?
        } else {
            key
        };

        disk_keys::sign(&key, &request.data, request.flags).map_err(|e| {
            log::error!("Signing with {} failed: {}", disk_key.path.display(), e);
            AgentError::Failure
        })
    }

    /// Decrypt an encrypted on-disk key, prompting via pinentry with
    /// up to 3 attempts. Mirrors the card PIN retry flow.
    fn decrypt_disk_key(
        cache: &Mutex<CredentialCache>,
        disk_key: &DiskKey,
        key: &ssh_key::PrivateKey,
    ) -> Result<ssh_key::PrivateKey, AgentError> {
        const MAX_RETRIES: u32 = 3;
        // Namespaced so an OpenSSH key can never collide with a card
        // ident or an OpenPGP fingerprint in the shared cache.
        let cache_key = format!(
            "ssh-disk:{}",
            disk_key.public.fingerprint(ssh_key::HashAlg::Sha256)
        );

        for attempt in 0..MAX_RETRIES {
            let passphrase = if attempt == 0 {
                let cached = {
                    let cache = cache.lock().map_err(|_| AgentError::Failure)?;
                    cache.get(&cache_key).cloned()
                };
                match cached {
                    Some(p) => p,
                    None => {
                        let desc = format!(
                            "Enter passphrase for SSH key\n\n{}",
                            disk_key.path.display()
                        );
                        pinentry::get_passphrase(&desc, "Passphrase", None).map_err(|e| {
                            log::error!("Failed to get passphrase: {}", e);
                            AgentError::Failure
                        })?
                    }
                }
            } else {
                if let Ok(mut cache) = cache.lock() {
                    cache.remove(&cache_key);
                }
                let desc = format!(
                    "Wrong passphrase for {} (attempt {}/{}). Try again",
                    disk_key.path.display(),
                    attempt + 1,
                    MAX_RETRIES
                );
                pinentry::get_passphrase(&desc, "Passphrase", None).map_err(|e| {
                    log::error!("Failed to get passphrase: {}", e);
                    AgentError::Failure
                })?
            };

            match key.decrypt(passphrase.as_bytes()) {
                Ok(decrypted) => {
                    if let Ok(mut cache) = cache.lock() {
                        cache.store(&cache_key, passphrase);
                    }
                    return Ok(decrypted);
                }
                Err(e) => {
                    log::warn!(
                        "Decrypt attempt {}/{} for {} failed: {}",
                        attempt + 1,
                        MAX_RETRIES,
                        disk_key.path.display(),
                        e
                    );
                }
            }
        }

        if let Ok(mut cache) = cache.lock() {
            cache.remove(&cache_key);
        }
        log::error!(
            "Failed to decrypt {} after {} attempts",
            disk_key.path.display(),
            MAX_RETRIES
        );
        Err(AgentError::Failure)
    }
}

/// Prepared data for an SSH signing operation.
struct SignData {
    algorithm: Algorithm,
    data: Vec<u8>,
    hash_alg: wecanencrypt::SshHashAlgorithm,
}

fn prepare_sign_data(request: &SignRequest) -> Option<SignData> {
    use super::{SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512};

    match request.credential.key_data() {
        KeyData::Ed25519(_) => Some(SignData {
            algorithm: Algorithm::Ed25519,
            data: request.data.clone(),
            hash_alg: wecanencrypt::SshHashAlgorithm::Sha256,
        }),
        KeyData::Rsa(_) => {
            if request.flags & SSH_AGENT_RSA_SHA2_256 != 0 {
                let digest = sha2::Sha256::digest(&request.data).to_vec();
                Some(SignData {
                    algorithm: Algorithm::Rsa {
                        hash: Some(ssh_key::HashAlg::Sha256),
                    },
                    data: digest,
                    hash_alg: wecanencrypt::SshHashAlgorithm::Sha256,
                })
            } else if request.flags & SSH_AGENT_RSA_SHA2_512 != 0 {
                let digest = sha2::Sha512::digest(&request.data).to_vec();
                Some(SignData {
                    algorithm: Algorithm::Rsa {
                        hash: Some(ssh_key::HashAlg::Sha512),
                    },
                    data: digest,
                    hash_alg: wecanencrypt::SshHashAlgorithm::Sha512,
                })
            } else {
                log::error!("Unsupported RSA hash flags");
                None
            }
        }
        KeyData::Ecdsa(ecdsa) => {
            let (alg, digest) = match ecdsa {
                ssh_key::public::EcdsaPublicKey::NistP256(_) => (
                    Algorithm::Ecdsa {
                        curve: ssh_key::EcdsaCurve::NistP256,
                    },
                    sha2::Sha256::digest(&request.data).to_vec(),
                ),
                ssh_key::public::EcdsaPublicKey::NistP384(_) => (
                    Algorithm::Ecdsa {
                        curve: ssh_key::EcdsaCurve::NistP384,
                    },
                    sha2::Sha384::digest(&request.data).to_vec(),
                ),
                ssh_key::public::EcdsaPublicKey::NistP521(_) => (
                    Algorithm::Ecdsa {
                        curve: ssh_key::EcdsaCurve::NistP521,
                    },
                    sha2::Sha512::digest(&request.data).to_vec(),
                ),
            };
            Some(SignData {
                algorithm: alg,
                data: digest,
                hash_alg: wecanencrypt::SshHashAlgorithm::Sha256,
            })
        }
        _ => {
            log::error!("Unsupported key type for SSH signing");
            None
        }
    }
}

/// RustCrypto accepts the fixed-width r || s encoding for all three curves.
/// Check the boundary as well as the total length before joining the fields.
fn ecdsa_signature(
    curve: ssh_key::EcdsaCurve,
    r: &[u8],
    s: &[u8],
) -> Result<Signature, AgentError> {
    use ssh_key::EcdsaCurve;
    if r.len() != s.len() {
        return Err(AgentError::Failure);
    }
    let bytes = [r, s].concat();
    match curve {
        EcdsaCurve::NistP256 => p256::ecdsa::Signature::from_slice(&bytes)
            .map_err(AgentError::other)?
            .try_into(),
        EcdsaCurve::NistP384 => p384::ecdsa::Signature::from_slice(&bytes)
            .map_err(AgentError::other)?
            .try_into(),
        EcdsaCurve::NistP521 => p521::ecdsa::Signature::from_slice(&bytes)
            .map_err(AgentError::other)?
            .try_into(),
    }
    .map_err(AgentError::other)
}

#[test]
fn ecdsa_signature_checks_both_scalar_widths() {
    use ssh_key::EcdsaCurve::*;
    for (curve, width) in [(NistP256, 32), (NistP384, 48), (NistP521, 66)] {
        let field = vec![1; width + 1];
        let sig = ecdsa_signature(curve, &field[..width], &field[..width]).unwrap();
        assert_eq!(sig.algorithm(), Algorithm::Ecdsa { curve });
        assert!(ecdsa_signature(curve, &field[..width - 1], &field).is_err());
        assert!(ecdsa_signature(curve, &field, &field).is_err());
    }
}

/// Parse an SSH public key line ("ssh-ed25519 AAAA... comment") into KeyData.
fn parse_ssh_pubkey_line(line: &str) -> Result<KeyData, String> {
    let line = line.trim();
    let pubkey = ssh_key::PublicKey::from_openssh(line)
        .map_err(|e| format!("Failed to parse SSH public key: {}", e))?;
    Ok(pubkey.key_data().clone())
}

/// Resolve the preferred pinentry program once at agent startup and log it.
///
/// Agents spawned by launchd often inherit a trimmed PATH, so the bare
/// name may not resolve. Logging the absolute path (or the fact that
/// nothing resolved) makes "agent fell back to STDIN" failures obvious
/// in the logs instead of requiring a post-mortem.
fn log_pinentry_at_startup() {
    match pinentry::resolve_pinentry() {
        Some((name, path)) => {
            log::info!("pinentry: using {} (resolved to {})", name, path.display())
        }
        #[cfg(windows)]
        None => log::warn!("GUI pinentry unavailable. Set PINENTRY_PROGRAM to the full path of a Windows pinentry executable."),
        #[cfg(not(windows))]
        None => log::warn!(
            "pinentry: no candidate resolved on PATH ({:?}) — \
             passphrase prompts will fall back to STDIN. \
             Set PINENTRY_PROGRAM=/opt/homebrew/bin/pinentry-mac or install pinentry.",
            std::env::var("PATH").unwrap_or_default(),
        ),
    }
}
