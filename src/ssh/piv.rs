//! Locally selected PIV identities. SSH clients can request signatures, never add slots.

mod card;

use std::ffi::CStr;
use std::str::FromStr;

use anyhow::{bail, ensure, Context, Result};
use keyroost_piv::Slot;
use ssh_key::public::KeyData;
use ssh_key::{Fingerprint, HashAlg, PublicKey};

pub(super) use card::{Connection, Key};

#[derive(Clone, Debug)]
pub struct Selection {
    slot: Slot,
    fingerprint: Fingerprint,
}

pub fn parse_slot(s: &str) -> Result<Slot> {
    let id = u8::from_str_radix(s, 16).context("expected a hexadecimal PIV slot")?;
    Slot::all()
        .into_iter()
        .chain(Slot::retired_all())
        .find(|slot| s.len() == 2 && slot.key_ref() == id)
        .context("expected a PIV key slot: 9A, 9C, 9D, 9E or 82–95")
}

pub fn parse_fingerprint(s: &str) -> Result<Fingerprint> {
    s.parse::<Fingerprint>()
        .ok()
        .filter(|fp| fp.is_sha256())
        .context("expected an OpenSSH SHA256: fingerprint")
}

impl FromStr for Selection {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let (slot, fp) = value
            .split_once('=')
            .context("expected SLOT=SHA256:FINGERPRINT")?;
        Ok(Self {
            slot: parse_slot(slot)?,
            fingerprint: parse_fingerprint(fp)?,
        })
    }
}

pub(super) fn pcsc_error(error: anyhow::Error) -> anyhow::Error {
    match error.downcast_ref::<pcsc::Error>() {
        Some(pcsc::Error::SharingViolation) => {
            error.context("smartcard reader busy; check scdaemon or another agent")
        }
        Some(
            pcsc::Error::RemovedCard | pcsc::Error::NoSmartcard | pcsc::Error::ReaderUnavailable,
        ) => error.context("PIV token missing or removed"),
        _ => error,
    }
}

fn inspect(slot: Slot) -> Result<Vec<Key>> {
    let mut keys = Vec::new();
    let mut errors = Vec::new();
    for reader in super::cards::reader_states()? {
        if !reader.event_state().contains(pcsc::State::PRESENT) {
            continue;
        }
        let mut connection = Connection::default();
        match connection
            .connect(reader.name())
            .and_then(|_| connection.read(slot))
        {
            Ok(key) => keys.push(key),
            Err(e) => errors.push(format!(
                "{}: {:#}",
                reader.name().to_string_lossy(),
                pcsc_error(e)
            )),
        }
    }
    if keys.is_empty() {
        if errors.is_empty() {
            bail!("no smart card present");
        }
        bail!("PIV {:02X}: {}", slot.key_ref(), errors.join("; "));
    }
    for error in errors {
        eprintln!("PIV {:02X}: {error}", slot.key_ref());
    }
    Ok(keys)
}

pub fn status(slot: Slot) -> Result<()> {
    let keys = inspect(slot)?;
    println!(
        "{}",
        keys.iter()
            .map(Key::status)
            .collect::<Vec<_>>()
            .join("\n\n")
    );
    Ok(())
}

pub fn export(slot: Slot, fingerprint: Option<Fingerprint>) -> Result<()> {
    let mut keys = inspect(slot)?
        .into_iter()
        .filter(|key| fingerprint.is_none_or(|fp| key.fingerprint() == fp));
    let key = keys.next().context("no matching PIV key")?;
    ensure!(
        keys.next().is_none(),
        "multiple PIV keys; specify the SSH fingerprint"
    );
    println!(
        "{}",
        PublicKey::new(key.ssh(), format!("PIV:{:02X}", slot.key_ref())).to_openssh()?
    );
    Ok(())
}

pub(super) struct Provider {
    selections: Vec<Selection>,
    slots: Vec<Slot>,
}

impl Provider {
    pub fn new(selections: Vec<Selection>) -> Self {
        let mut slots = Vec::new();
        for selected in &selections {
            if !slots.contains(&selected.slot) {
                slots.push(selected.slot);
            }
        }
        Self { selections, slots }
    }

    pub fn reserves(&self, key: &KeyData) -> bool {
        if self.selections.is_empty() {
            return false;
        }
        let fingerprint = key.fingerprint(HashAlg::Sha256);
        self.selections.iter().any(|s| s.fingerprint == fingerprint)
    }

    pub fn discover(&self, reader: &CStr, connection: &mut Connection) -> Vec<Key> {
        if self.slots.is_empty() {
            return Vec::new();
        }
        if let Err(e) = connection.connect(reader) {
            log::warn!("PIV connection: {:#}", pcsc_error(e));
            return Vec::new();
        }
        let mut keys = Vec::new();
        for &slot in &self.slots {
            match connection.read(slot) {
                Ok(key) => {
                    let fp = key.fingerprint();
                    if self
                        .selections
                        .iter()
                        .any(|s| s.slot == slot && s.fingerprint == fp)
                    {
                        keys.push(key);
                    }
                }
                Err(e) if e.is::<pcsc::Error>() => {
                    log::warn!("PIV connection: {:#}", pcsc_error(e));
                    return Vec::new();
                }
                Err(e) => log::warn!("PIV {:02X}: {:#}", slot.key_ref(), pcsc_error(e)),
            }
        }
        keys
    }
}
