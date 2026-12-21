//! SSH card keys share one operation lock per physical reader. The public
//! snapshot stays available while a signer is waiting for a PIN or touch.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, TryLockError};

use anyhow::{anyhow, ensure, Context, Result};
use card_backend_pcsc::PcscBackend;
use openpgp_card::ocard::crypto::{HashAlgo, SigningAlgo};
use openpgp_card::ocard::KeyType;
use openpgp_card::{state::Open, Card};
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
    public: KeyData,
    touch: bool,
}

fn openpgp(reader: &CStr) -> Result<Card<Open>> {
    let context = pcsc::Context::establish(pcsc::Scope::User)?;
    let backend = PcscBackend::from_pcsc_reader(&context, reader, None)?;
    Ok(Card::new(backend)?)
}

impl OpenPgp {
    fn read(reader: &CStr, path: Option<&PathBuf>) -> Result<Self> {
        let mut card = openpgp(reader)?;
        let mut tx = card.transaction()?;
        let ident = tx.application_identifier()?.ident();
        let fingerprint = tx
            .fingerprint(KeyType::Authentication)?
            .context("no authentication key")?;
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
        let data = store::open_keystore(path)?
            .find_by_subkey_fingerprint(&fingerprint)?
            .context("OpenPGP authentication key missing from keystore")?;
        let line = wecanencrypt::get_ssh_pubkey(&data, Some(&ident))?;
        let public = PublicKey::from_openssh(&line)?.key_data().clone();
        Ok(Self {
            ident,
            holder,
            fingerprint,
            public,
            touch,
        })
    }

    pub fn authenticate(
        &self,
        reader: &CStr,
        pin: &str,
        algorithm: &Algorithm,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let mut card = openpgp(reader)?;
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
    OpenPgp(OpenPgp),
    Piv(piv::Key),
}

impl Key {
    pub fn identity(&self) -> Identity {
        match self {
            Self::OpenPgp(key) => Identity {
                pubkey: key.public.clone(),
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
    openpgp: Option<OpenPgp>,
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
        // Selecting OpenPGP can end a PIV PIN ONCE session. Keep its public
        // identity while the same token and configured keys remain present.
        let mut keys = self
            .keys
            .lock()
            .map_err(|_| anyhow!("card identity lock failed"))?;
        if !piv.is_empty()
            && keys.piv.len() == piv.len()
            && keys.piv.iter().zip(&piv).all(|(a, b)| a.same_identity(b))
        {
            keys.piv = piv;
            return Ok(());
        }
        drop(keys);
        *connection = piv::Connection::default();
        let openpgp = match OpenPgp::read(&self.name, path) {
            Ok(key) if !provider.reserves(&key.public) => Some(key),
            Ok(_) => None,
            Err(e) => {
                log::debug!("OpenPGP discovery: {e:#}");
                None
            }
        };
        keys = self
            .keys
            .lock()
            .map_err(|_| anyhow!("card identity lock failed"))?;
        *keys = Keys { openpgp, piv };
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
            if let Some(key) = &reader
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
            if let Some(key) = &keys.openpgp {
                targets.push((reader.clone(), Key::OpenPgp(key.clone())));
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
