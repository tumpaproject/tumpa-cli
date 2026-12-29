//! On-demand SSH discovery for readers shared by OpenPGP and PIV.
//!
//! Reader presence, slot contents and local certificates change independently.
//! [`Cards::targets`] checks PC/SC presence even on a signing cache hit.
//! [`Reader::discover`] refreshes the public snapshot and resolves certificates.
//! A signer still validates the physical key inside its own transaction.
//!
//! Take the reader map or a reader's operation lock before its snapshot lock,
//! then the credential lock if needed. Release the map before card I/O. Only
//! the operation lock spans a prompt or touch, so a busy reader can still
//! publish its last snapshot and other readers can serve requests.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};

use anyhow::{anyhow, ensure, Context, Result};
use card_backend_pcsc::PcscBackend;
use openpgp_card::ocard::crypto::{HashAlgo, SigningAlgo};
use openpgp_card::ocard::{KeyType, StatusBytes};
use openpgp_card::{Card, Error as CardError};
use ssh_agent_lib::proto::Identity;
use ssh_key::public::KeyData;
use ssh_key::{Algorithm, PublicKey};
use zeroize::Zeroizing;

use super::piv;
use crate::cache::CredentialCache;
use crate::{notify, store};

/// Take a snapshot without selecting an application or resetting any cards.
pub(super) fn reader_states() -> Result<Vec<pcsc::ReaderState>> {
    let ctx = pcsc::Context::establish(pcsc::Scope::User).context("Failed to connect to PC/SC")?;
    let mut readers: Vec<_> = ctx
        .list_readers_owned()?
        .into_iter()
        .map(|name| pcsc::ReaderState::new(name, pcsc::State::UNAWARE))
        .collect();
    if !readers.is_empty() {
        ctx.get_status_change(std::time::Duration::ZERO, &mut readers)?;
    }
    Ok(readers)
}

/// Public information about one OpenPGP authentication slot. The card
/// identifier locates a PIN and the fingerprint locates a certificate.
#[derive(Clone)]
pub(super) struct OpenPgp {
    pub ident: String,
    pub holder: Option<String>,
    fingerprint: String,
    touch: bool,
}

fn openpgp_backend(reader: &CStr) -> Result<PcscBackend> {
    let context = pcsc::Context::establish(pcsc::Scope::User)?;
    Ok(PcscBackend::from_pcsc_reader(&context, reader, None)?)
}

/// A failed read must be retried even during a PIV session. A confirmed
/// empty slot can be reused until a fresh OpenPGP check is needed.
#[derive(Clone, Default)]
enum OpenPgpSlot {
    #[default]
    Unread,
    Empty,
    Present(OpenPgp),
}

impl OpenPgpSlot {
    fn matches(&self, key: &OpenPgp) -> bool {
        matches!(self, Self::Present(current)
            if current.ident == key.ident && current.fingerprint == key.fingerprint)
    }

    fn read(reader: &CStr) -> Result<Self> {
        let mut card = match Card::new(openpgp_backend(reader)?) {
            Err(CardError::CardStatus(StatusBytes::FileOrApplicationNotFound)) => {
                return Ok(Self::Empty);
            }
            result => result?,
        };
        let mut tx = card.transaction()?;
        let ident = tx.application_identifier()?.ident();
        let Some(fingerprint) = tx.fingerprint(KeyType::Authentication)? else {
            return Ok(Self::Empty);
        };
        let fingerprint = hex::encode_upper(fingerprint.as_bytes());
        let holder = tx.cardholder_name().ok();
        let uif = tx.user_interaction_flag(KeyType::Authentication);
        drop(tx);
        let touch = match uif {
            Ok(Some(flag)) => flag.touch_policy().touch_required(),
            Ok(None) => {
                // Older YubiKeys expose the flag only through GET DATA D8.
                let mut backend = card.into_backend();
                let mut tx = backend.transaction(None)?;
                matches!(
                    tx.transmit(&[0, 0xca, 0, 0xd8, 0], 258).as_deref(),
                    Ok([1..=4, _, 0x90, 0])
                )
            }
            Err(e) => {
                log::warn!("Cannot read OpenPGP authentication touch policy: {e}");
                true
            }
        };
        Ok(Self::Present(OpenPgp {
            ident,
            holder,
            fingerprint,
            touch,
        }))
    }
}

impl OpenPgp {
    fn public_key(&self, path: Option<&PathBuf>) -> Result<KeyData> {
        let data = store::open_keystore(path)?
            .find_by_subkey_fingerprint(&self.fingerprint)?
            .context("OpenPGP authentication key missing from keystore")?;
        let line = wecanencrypt::get_ssh_pubkey(&data, Some(&self.ident))?;
        Ok(PublicKey::from_openssh(&line)?.key_data().clone())
    }

    /// Validates both the card and its current authentication subkey before
    /// sending the PIN, since either can change while pinentry is open.
    ///
    /// # Errors
    ///
    /// Returns card and transport errors or an identity mismatch. Preserves
    /// the card's status so callers can distinguish a rejected PIN.
    pub fn authenticate(
        &self,
        reader: &CStr,
        pin: &str,
        algorithm: &Algorithm,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let mut card = Card::new(openpgp_backend(reader)?)?;
        let mut tx = card.transaction()?;
        let fp = tx
            .fingerprint(KeyType::Authentication)?
            .context("no authentication key")?;
        ensure!(
            tx.application_identifier()?.ident() == self.ident
                && hex::encode_upper(fp.as_bytes()) == self.fingerprint,
            "OpenPGP card or authentication key changed"
        );
        tx.verify_user_pin(pin.into())?;
        if self.touch {
            let ident = self.ident.clone();
            tokio::task::spawn_blocking(move || {
                notify::touch_prompt(notify::TouchOp::Auth, Some(&ident))
            });
        }
        let algo = match algorithm {
            Algorithm::Rsa {
                hash: Some(ssh_key::HashAlg::Sha256),
            } => SigningAlgo::RSA(HashAlgo::SHA256),
            Algorithm::Rsa {
                hash: Some(ssh_key::HashAlg::Sha512),
            } => SigningAlgo::RSA(HashAlgo::SHA512),
            _ => SigningAlgo::ECC,
        };
        Ok(tx.card().authenticate_for_hash(algo, data)?)
    }
}

/// A public SSH key and the application responsible for signing with it.
pub(super) enum Key {
    OpenPgp(OpenPgp, KeyData),
    Piv(piv::Key),
}

impl Key {
    pub fn identity(&self) -> Identity {
        match self {
            Self::OpenPgp(key, public) => Identity {
                credential: public.clone().into(),
                comment: format!("card:{}", key.ident),
            },
            Self::Piv(key) => Identity {
                credential: key.ssh().into(),
                comment: format!("PIV:{:02X}", key.slot.key_ref()),
            },
        }
    }
}

/// A change in the PC/SC event count or answer to reset (ATR) retires the
/// old connection even if the operating system reused the reader name.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct ReaderId {
    name: CString,
    generation: u32,
    atr: Vec<u8>,
}

#[derive(Default)]
struct Keys {
    openpgp: OpenPgpSlot,
    openpgp_public: Option<KeyData>,
    piv: Vec<piv::Key>,
}

impl Keys {
    // Always take the snapshot lock before the credential lock. Evict while
    // the old identifier is still available, even after a failed card read.
    fn clear_openpgp(&mut self, cache: &Mutex<CredentialCache>) -> Result<()> {
        if let OpenPgpSlot::Present(key) = &self.openpgp {
            cache
                .lock()
                .map_err(|_| anyhow!("credential cache lock failed"))?
                .remove(&key.ident);
        }
        self.openpgp = OpenPgpSlot::Unread;
        self.openpgp_public = None;
        Ok(())
    }
}

/// State shared by sessions using the same reader and card generation.
pub(super) struct Reader {
    /// PC/SC name used to open this specific reader.
    pub name: CString,
    /// Serializes both applications because selecting one can reset the other.
    pub operation: Mutex<piv::Connection>,
    keys: Mutex<Keys>,
}

impl Reader {
    fn keys(&self) -> Result<MutexGuard<'_, Keys>> {
        self.keys
            .lock()
            .map_err(|_| anyhow!("card identity lock failed"))
    }

    /// Invalidates the slot after removal or unsuccessful card validation.
    ///
    /// # Errors
    ///
    /// Fails if a snapshot or credential lock is poisoned.
    pub fn clear_openpgp(&self, cache: &Mutex<CredentialCache>) -> Result<()> {
        self.keys()?.clear_openpgp(cache)
    }

    /// Caches the PIN only if the authenticated slot is still current.
    ///
    /// An in-flight operation may finish after another client observed removal.
    /// Hold the snapshot lock through the write so eviction cannot race it.
    ///
    /// # Errors
    ///
    /// Fails if a snapshot or credential lock is poisoned.
    pub fn remember_pin(
        &self,
        key: &OpenPgp,
        pin: Zeroizing<String>,
        cache: &Mutex<CredentialCache>,
    ) -> Result<()> {
        let keys = self.keys()?;
        if keys.openpgp.matches(key) {
            cache
                .lock()
                .map_err(|_| anyhow!("credential cache lock failed"))?
                .store(&key.ident, pin);
        }
        Ok(())
    }

    /// Refreshes an idle reader. A signing miss can force a slot read even
    /// when a listing would defer it to preserve the PIV session.
    fn discover(
        &self,
        provider: &piv::Provider,
        path: Option<&PathBuf>,
        cache: &Mutex<CredentialCache>,
        force_openpgp: bool,
    ) -> Result<()> {
        let mut connection = match self.operation.try_lock() {
            Ok(connection) => connection,
            Err(TryLockError::WouldBlock) => return Ok(()),
            Err(_) => return Err(anyhow!("card operation lock failed")),
        };
        let piv = provider.discover(&self.name, &mut connection);
        // Only defer a slot read while preserving an uninterrupted PIV
        // signing session. Always retry local certificate resolution.
        let mut openpgp = {
            let keys = self.keys()?;
            if !force_openpgp
                && connection.preserve_session()
                && !piv.is_empty()
                && keys.piv.len() == piv.len()
                && keys.piv.iter().zip(&piv).all(|(a, b)| a.same_identity(b))
            {
                keys.openpgp.clone()
            } else {
                OpenPgpSlot::Unread
            }
        };
        if matches!(openpgp, OpenPgpSlot::Unread) {
            *connection = piv::Connection::default();
            openpgp = OpenPgpSlot::read(&self.name).unwrap_or_else(|e| {
                log::debug!("OpenPGP discovery: {e:#}");
                OpenPgpSlot::Unread
            });
        }
        let openpgp_public = match &openpgp {
            OpenPgpSlot::Present(key) => key
                .public_key(path)
                .inspect_err(|e| log::debug!("OpenPGP keystore lookup: {e:#}"))
                .ok()
                .filter(|public| !provider.reserves(public)),
            _ => None,
        };
        let mut keys = self.keys()?;
        if let OpenPgpSlot::Present(old) = &keys.openpgp {
            if !openpgp.matches(old) {
                keys.clear_openpgp(cache)?;
            }
        }
        *keys = Keys {
            openpgp,
            openpgp_public,
            piv,
        };
        Ok(())
    }
}

/// Reader generations and the fixed PIV selection shared by an agent.
pub(super) struct Cards {
    pub piv: piv::Provider,
    readers: Mutex<BTreeMap<ReaderId, Arc<Reader>>>,
}

impl Cards {
    pub fn new(selected: Vec<piv::Selection>) -> Self {
        Self {
            piv: piv::Provider::new(selected),
            readers: Mutex::default(),
        }
    }

    /// Retires missing, replaced and exclusively held readers before lookup.
    /// If PC/SC cannot report presence, invalidate all readers before
    /// propagating the error. A later request can rebuild the registry.
    fn sync_readers(&self, cache: &Mutex<CredentialCache>) -> Result<Vec<Arc<Reader>>> {
        let states = reader_states();
        let mut active = self
            .readers
            .lock()
            .map_err(|_| anyhow!("reader lock failed"))?;
        let mut next = BTreeMap::new();
        // Defer `states?` until after eviction so errors cannot strand PINs.
        for state in states.iter().flatten() {
            if !state.event_state().contains(pcsc::State::PRESENT) {
                continue;
            }
            if state.event_state().contains(pcsc::State::EXCLUSIVE) {
                log::warn!("Smartcard reader busy: check scdaemon or another agent");
                continue;
            }
            let id = ReaderId {
                name: state.name().to_owned(),
                generation: state.event_count(),
                atr: state.atr().to_vec(),
            };
            let reader = active.remove(&id).unwrap_or_else(|| {
                Arc::new(Reader {
                    name: id.name.clone(),
                    operation: Mutex::default(),
                    keys: Mutex::default(),
                })
            });
            next.insert(id, reader);
        }
        let devices: Vec<_> = next.values().cloned().collect();
        let removed = std::mem::replace(&mut *active, next);
        for reader in removed.values() {
            reader.clear_openpgp(cache)?;
        }
        drop(active);
        states?;
        Ok(devices)
    }

    /// Returns possible signing targets for a listing or direct request.
    ///
    /// `None` lists all identities. A requested public key can use a cached
    /// target only after checking presence. A token moved to another reader
    /// is discovered before dispatch, without replaying a signing command.
    ///
    /// # Errors
    ///
    /// Returns PC/SC enumeration and lock errors. Individual unreadable
    /// slots are omitted so other identities remain available.
    pub fn targets(
        &self,
        path: Option<&PathBuf>,
        cache: &Mutex<CredentialCache>,
        requested: Option<&KeyData>,
    ) -> Result<Vec<(Arc<Reader>, Key)>> {
        let devices = self.sync_readers(cache)?;
        if let Some(public) = requested {
            let cached = self.snapshot()?;
            if cached
                .iter()
                .any(|(_, key)| key.identity().credential.key_data() == public)
            {
                return Ok(cached);
            }
        }
        // A PIV selection excludes all other providers. For other misses,
        // recheck the card in case the OpenPGP key was provisioned in place.
        let force_openpgp = requested.is_some_and(|key| !self.piv.reserves(key));
        for reader in devices {
            reader.discover(&self.piv, path, cache, force_openpgp)?;
        }
        self.snapshot()
    }

    fn snapshot(&self) -> Result<Vec<(Arc<Reader>, Key)>> {
        let active = self
            .readers
            .lock()
            .map_err(|_| anyhow!("reader lock failed"))?;
        let mut targets = Vec::new();
        for reader in active.values() {
            let keys = reader.keys()?;
            if let (OpenPgpSlot::Present(key), Some(public)) = (&keys.openpgp, &keys.openpgp_public)
            {
                targets.push((reader.clone(), Key::OpenPgp(key.clone(), public.clone())));
            }
            targets.extend(
                keys.piv
                    .iter()
                    .map(|key| (reader.clone(), Key::Piv(key.clone()))),
            );
        }
        Ok(targets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_signature_cannot_restore_an_evicted_pin() -> Result<()> {
        let cache = Mutex::new(CredentialCache::new());
        let key = OpenPgp {
            ident: "0006:00000001".into(),
            holder: None,
            fingerprint: "AA".repeat(20),
            touch: false,
        };
        let reader = Reader {
            name: CString::new("reader")?,
            operation: Mutex::default(),
            keys: Mutex::default(),
        };
        reader.keys()?.openpgp = OpenPgpSlot::Present(key.clone());
        reader.remember_pin(&key, Zeroizing::new("test".into()), &cache)?;
        assert!(cache.lock().unwrap().get(&key.ident).is_some());

        reader.clear_openpgp(&cache)?;
        reader.remember_pin(&key, Zeroizing::new("test".into()), &cache)?;
        assert!(cache.lock().unwrap().get(&key.ident).is_none());

        // Reprovisioning can also change the key without changing the serial.
        reader.keys()?.openpgp = OpenPgpSlot::Present(OpenPgp {
            fingerprint: "BB".repeat(20),
            ..key.clone()
        });
        reader.remember_pin(&key, Zeroizing::new("test".into()), &cache)?;
        assert!(cache.lock().unwrap().get(&key.ident).is_none());
        Ok(())
    }
}
