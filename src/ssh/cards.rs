//! SSH card keys share one operation lock per physical reader. The public
//! snapshot stays available while a signer is waiting for a PIN or touch.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, TryLockError};

use anyhow::{anyhow, ensure, Context, Result};
use card_backend_pcsc::PcscBackend;
use openpgp_card::ocard::crypto::{HashAlgo, SigningAlgo};
use openpgp_card::ocard::{KeyType, StatusBytes};
use openpgp_card::{Card, Error as CardError};
use ssh_agent_lib::proto::Identity;
use ssh_key::public::KeyData;
use ssh_key::{Algorithm, PublicKey};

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

#[derive(Clone, Default)]
enum OpenPgpSlot {
    #[default]
    Unread,
    Empty,
    Present(OpenPgp),
}

impl OpenPgpSlot {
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

pub(super) enum Key {
    OpenPgp(OpenPgp, KeyData),
    Piv(piv::Key),
}

impl Key {
    pub fn identity(&self) -> Identity {
        match self {
            Self::OpenPgp(key, public) => Identity {
                pubkey: public.clone(),
                comment: format!("card:{}", key.ident),
            },
            Self::Piv(key) => Identity {
                pubkey: key.ssh(),
                comment: format!("PIV:{:02X}", key.slot.key_ref()),
            },
        }
    }
}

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

pub(super) struct Reader {
    pub name: CString,
    pub operation: Mutex<piv::Connection>,
    keys: Mutex<Keys>,
}

impl Reader {
    fn discover(&self, provider: &piv::Provider, path: Option<&PathBuf>) -> Result<()> {
        let mut connection = match self.operation.try_lock() {
            Ok(connection) => connection,
            Err(TryLockError::WouldBlock) => return Ok(()),
            Err(_) => return Err(anyhow!("card operation lock failed")),
        };
        let piv = provider.discover(&self.name, &mut connection);
        // Selecting OpenPGP can end a PIV PIN ONCE session. Reuse the card's
        // fingerprint, but retry a missing certificate in the local keystore.
        let mut openpgp = {
            let keys = self
                .keys
                .lock()
                .map_err(|_| anyhow!("card identity lock failed"))?;
            if !piv.is_empty()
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
        let mut keys = self
            .keys
            .lock()
            .map_err(|_| anyhow!("card identity lock failed"))?;
        *keys = Keys {
            openpgp,
            openpgp_public,
            piv,
        };
        Ok(())
    }
}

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

    pub fn refresh(&self, path: Option<&PathBuf>, cache: &Mutex<CredentialCache>) -> Result<()> {
        let states = reader_states();
        let mut active = self
            .readers
            .lock()
            .map_err(|_| anyhow!("reader lock failed"))?;
        let mut next = BTreeMap::new();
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
        drop(active);
        for reader in removed.values() {
            if let OpenPgpSlot::Present(key) = &reader
                .keys
                .lock()
                .map_err(|_| anyhow!("card identity lock failed"))?
                .openpgp
            {
                cache
                    .lock()
                    .map_err(|_| anyhow!("credential cache lock failed"))?
                    .remove(&key.ident);
            }
        }
        states?;
        for reader in devices {
            reader.discover(&self.piv, path)?;
        }
        Ok(())
    }

    pub fn targets(&self) -> Result<Vec<(Arc<Reader>, Key)>> {
        let active = self
            .readers
            .lock()
            .map_err(|_| anyhow!("reader lock failed"))?;
        let mut targets = Vec::new();
        for reader in active.values() {
            let keys = reader
                .keys
                .lock()
                .map_err(|_| anyhow!("card identity lock failed"))?;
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
