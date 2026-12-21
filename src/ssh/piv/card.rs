//! PIV operations scoped to a PC/SC transaction. Only the card retains PIN verification.

use std::ffi::CStr;
use std::io::Read;

use anyhow::{bail, ensure, Context, Result};
use keyroost_piv::{self as piv, KeyAlg, PinPolicy, Slot, TouchPolicy};
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use signature::hazmat::PrehashVerifier;
use ssh_key::public::{EcdsaPublicKey, KeyData};
use ssh_key::{Fingerprint, HashAlg};
use zeroize::Zeroizing;

use crate::pinentry::assuan::{run_pinentry, PromptOutcome};

const MAX_RESPONSE: usize = 65536;

#[derive(Clone)]
pub(in crate::ssh) struct Key {
    pub slot: Slot,
    serial: Option<u128>,
    public: VerifyingKey,
    origin: Option<u8>,
    pin: Option<PinPolicy>,
    touch: Option<TouchPolicy>,
}

impl Key {
    pub fn ssh(&self) -> KeyData {
        KeyData::Ecdsa(EcdsaPublicKey::from(&self.public))
    }

    pub fn fingerprint(&self) -> Fingerprint {
        self.ssh().fingerprint(HashAlg::Sha256)
    }

    pub fn status(&self) -> String {
        let origin = match self.origin {
            Some(1) => "GENERATED",
            Some(2) => "IMPORTED",
            _ => "unknown",
        };
        let policy = |value: Option<String>| value.unwrap_or_else(|| "unknown".into());
        format!(
            "PIV slot: {:02X}\nSerial: {}\nAlgorithm: ECDSA P-256\nSSH fingerprint: {}\n\
             Origin: {origin}\nPIN policy: {}\nTouch policy: {}",
            self.slot.key_ref(),
            self.serial
                .map_or_else(|| "unknown".into(), |n| n.to_string()),
            self.fingerprint(),
            policy(self.pin.map(|p| format!("{p:?}").to_uppercase())),
            policy(self.touch.map(|p| format!("{p:?}").to_uppercase())),
        )
    }

    pub fn same_identity(&self, other: &Self) -> bool {
        self.slot == other.slot && self.serial == other.serial && self.public == other.public
    }

    fn check(&self, tx: &Transaction<'_>) -> Result<Self> {
        let current = read_key(tx, self.slot)?;
        ensure!(
            self.same_identity(&current),
            "PIV device or slot key changed"
        );
        Ok(current)
    }
}

struct Transaction<'a>(pcsc::Transaction<'a>);

impl Transaction<'_> {
    fn exchange(&self, command: &[u8]) -> Result<(u16, Vec<u8>)> {
        let mut data = Vec::new();
        let mut buffer = [0; pcsc::MAX_BUFFER_SIZE];
        let next = piv::get_response();
        let mut command = command;
        loop {
            let response = self.0.transmit(command, &mut buffer)?;
            let (body, sw) = response
                .split_last_chunk::<2>()
                .context("short PIV response")?;
            ensure!(
                data.len() + body.len() <= MAX_RESPONSE,
                "oversized PIV response"
            );
            data.extend_from_slice(body);
            if sw[0] != piv::SW_MORE_DATA {
                return Ok((u16::from_be_bytes(*sw), data));
            }
            ensure!(!body.is_empty(), "empty PIV continuation");
            command = &next;
        }
    }

    fn sign(&self, key: &Key, digest: &[u8; 32]) -> Result<(u16, Vec<u8>)> {
        let slot = key.slot.key_ref();
        if !matches!(key.touch, Some(TouchPolicy::Never | TouchPolicy::Default)) {
            let fingerprint = key.fingerprint().to_string();
            tokio::task::spawn_blocking(move || {
                crate::notify::piv_touch_prompt(slot, &fingerprint)
            });
        }
        self.exchange(&piv::general_auth_sign(KeyAlg::EccP256.id(), slot, digest))
    }
}

#[derive(Default)]
pub(in crate::ssh) struct Connection {
    card: Option<pcsc::Card>,
    selected: bool,
}

impl Connection {
    pub fn connect(&mut self, reader: &CStr) -> Result<()> {
        if self.card.is_none() {
            let context = pcsc::Context::establish(pcsc::Scope::User)?;
            self.card =
                Some(context.connect(reader, pcsc::ShareMode::Shared, pcsc::Protocols::T1)?);
            self.selected = false;
        }
        Ok(())
    }

    pub fn read(&mut self, slot: Slot) -> Result<Key> {
        read_key(&self.begin()?, slot)
    }

    fn begin(&mut self) -> Result<Transaction<'_>> {
        let card = self.card.as_mut().context("PIV token disconnected")?;
        let tx = Transaction(match card.transaction2() {
            Ok(tx) => tx,
            Err((card, pcsc::Error::ResetCard)) => {
                self.selected = false;
                card.reconnect(
                    pcsc::ShareMode::Shared,
                    pcsc::Protocols::T1,
                    pcsc::Disposition::LeaveCard,
                )?;
                card.transaction()?
            }
            Err((_, e)) => return Err(e.into()),
        });
        // A redundant SELECT can clear PIN ONCE. Probe the current application
        // after another PC/SC client may have switched it to OpenPGP.
        if self.selected {
            let (status, version) = tx.exchange(&piv::get_version())?;
            self.selected = status == piv::SW_OK && version.len() == 3;
        }
        if !self.selected {
            let (status, _) = tx.exchange(&piv::select_full())?;
            ensure!(
                status == piv::SW_OK,
                "PIV application unavailable ({status:04X})"
            );
            self.selected = true;
        }
        Ok(tx)
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        if let Some(card) = self.card.take() {
            // pcsc::Card's default drop resets the other applications on the token.
            let _ = card.disconnect(pcsc::Disposition::LeaveCard);
        }
    }
}

fn point(bytes: &[u8]) -> Result<VerifyingKey> {
    VerifyingKey::from_sec1_bytes(bytes).context("invalid PIV P-256 public point")
}

fn certificate_key(data: &[u8]) -> Result<VerifyingKey> {
    let inner = piv::unwrap_data_object(data)?;
    // GnuPG may store a bare generated public key in the certificate object.
    if let Some([alg, 0x7f, 0x49, rest @ ..]) = inner.strip_prefix(&[0x80, 1]) {
        ensure!(
            *alg == KeyAlg::EccP256.id(),
            "unsupported PIV key algorithm"
        );
        let (len, header) = piv::read_ber_len(rest)?;
        ensure!(rest.len() == header + len, "invalid PIV public key");
        return metadata_point(&rest[header..]);
    }
    let (der, compressed) =
        piv::cert_object_parts(inner).context("invalid PIV certificate object")?;
    let mut decoded = Vec::new();
    let der = if compressed {
        flate2::read::GzDecoder::new(der)
            .take(MAX_RESPONSE as u64 + 1)
            .read_to_end(&mut decoded)?;
        ensure!(decoded.len() <= MAX_RESPONSE, "oversized PIV certificate");
        &decoded
    } else {
        der
    };
    match piv::x509_parse::parse_certificate_public_key(der).context("invalid PIV certificate")? {
        (KeyAlg::EccP256, piv::PublicKey::Ecc { point: bytes }) => point(&bytes),
        _ => bail!("PIV certificate is not ECDSA P-256"),
    }
}

fn metadata_point(data: &[u8]) -> Result<VerifyingKey> {
    let bytes = data
        .strip_prefix(&[0x86, 65])
        .context("invalid PIV EC key")?;
    ensure!(bytes.len() == 65, "invalid PIV EC point length");
    point(bytes)
}

fn read_key(tx: &Transaction<'_>, slot: Slot) -> Result<Key> {
    let serial = match tx.exchange(&piv::get_serial())? {
        (piv::SW_OK, bytes) => Some(piv::parse_serial(&bytes)?),
        (0x6d00 | 0x6a81 | 0x6a86, _) => None,
        (status, _) => bail!("cannot read PIV serial ({status:04X})"),
    };
    let metadata = match tx.exchange(&piv::get_metadata(slot.key_ref()))? {
        (piv::SW_OK, data) => piv::parse_metadata(&data)?,
        (0x6d00 | 0x6a81 | 0x6a86, _) => piv::Metadata::default(),
        (piv::SW_REFERENCE_NOT_FOUND | piv::SW_NOT_FOUND, _) => bail!("empty PIV slot"),
        (status, _) => bail!("cannot read PIV metadata ({status:04X})"),
    };
    if let Some(algorithm) = metadata.algorithm {
        ensure!(
            algorithm == KeyAlg::EccP256.id(),
            "unsupported PIV algorithm {algorithm:02X}; expected ECDSA P-256"
        );
    }
    let public = metadata
        .public_key
        .as_deref()
        .map(metadata_point)
        .transpose()?;
    let cert = match tx.exchange(&piv::get_data(&slot.cert_object_tag()))? {
        (piv::SW_OK, data) if data == [0x53, 0] => None,
        (piv::SW_OK, data) => Some(certificate_key(&data)?),
        (piv::SW_NOT_FOUND | piv::SW_REFERENCE_NOT_FOUND, _) => None,
        (status, _) => bail!("cannot read PIV certificate ({status:04X})"),
    };
    if let (Some(a), Some(b)) = (&public, &cert) {
        ensure!(a == b, "PIV certificate and slot public keys disagree");
    }
    Ok(Key {
        slot,
        serial,
        public: public.or(cert).context("no PIV public key")?,
        origin: metadata.origin,
        pin: metadata.policy.and_then(|(p, _)| PinPolicy::from_id(p)),
        touch: metadata.policy.and_then(|(_, t)| TouchPolicy::from_id(t)),
    })
}

fn needs_pin(tx: &Transaction<'_>, key: &Key) -> Result<bool> {
    if key.pin == Some(PinPolicy::Never)
        || (key.slot == Slot::CardAuthentication && key.pin == Some(PinPolicy::Default))
    {
        return Ok(false);
    }
    let force = key.pin == Some(PinPolicy::Always)
        || (key.slot == Slot::Signature && matches!(key.pin, None | Some(PinPolicy::Default)));
    match tx.exchange(&piv::verify_pin_status())?.0 {
        piv::SW_OK => Ok(force),
        0x63c1..=0x63cf => Ok(true),
        0x63c0 | piv::SW_AUTH_BLOCKED => bail!("PIV PIN is blocked"),
        status => bail!("cannot query PIV PIN verification ({status:04X})"),
    }
}

fn prompt(key: &Key, retry: bool) -> Result<Zeroizing<String>> {
    let mut description = format!(
        "PIV {:02X} — SSH signature\n{}",
        key.slot.key_ref(),
        key.fingerprint()
    );
    if retry {
        description.push_str(
            "\nThe key may require a PIN, or touch may have timed out.\n\
             Enter your PIN to retry this signature once, or cancel.",
        );
    }
    match run_pinentry(&description, "PIV PIN", None) {
        PromptOutcome::Got(pin) => Ok(pin),
        PromptOutcome::Cancelled => bail!("PIV PIN entry cancelled"),
        _ => bail!("PIV PIN entry unavailable; check local pinentry"),
    }
}

impl Connection {
    pub fn sign(&mut self, reader: &CStr, key: &Key, data: &[u8]) -> Result<ssh_key::Signature> {
        self.connect(reader)?;
        self.sign_digest(key, &Sha256::digest(data).into())
            .inspect_err(|e| {
                if e.is::<pcsc::Error>() {
                    *self = Self::default();
                }
            })
    }

    fn request_signature(&mut self, expected: &Key, digest: &[u8; 32]) -> Result<(u16, Vec<u8>)> {
        let tx = self.begin()?;
        let key = expected.check(&tx)?;
        // A certificate-only 9E key can sign even when the shared PIN is blocked.
        let unknown_9e = key.slot == Slot::CardAuthentication && key.pin.is_none();
        if unknown_9e {
            let (status, data) = tx.sign(&key, digest)?;
            let offer_retry = status == piv::SW_SECURITY_NOT_SATISFIED
                && data.is_empty()
                && needs_pin(&tx, &key)?;
            if !offer_retry {
                return Ok((status, data));
            }
        } else if !needs_pin(&tx, &key)? {
            return tx.sign(&key, digest);
        }
        drop(tx);
        let pin = prompt(&key, unknown_9e)?;
        let verify = Zeroizing::new(
            piv::verify_pin(pin.as_bytes())
                .map_err(|_| anyhow::anyhow!("PIV PIN must be 6–8 bytes"))?,
        );
        drop(pin);
        let tx = self.begin()?;
        let key = expected.check(&tx)?;
        match tx.exchange(&verify)?.0 {
            piv::SW_OK => {}
            0x63c0 | piv::SW_AUTH_BLOCKED => bail!("PIV PIN is blocked"),
            sw @ 0x63c1..=0x63cf => bail!("PIV PIN rejected ({} tries remaining)", sw & 15),
            status => bail!("PIV verification failed ({status:04X})"),
        }
        drop(verify);
        tx.sign(&key, digest)
    }

    fn sign_digest(&mut self, key: &Key, digest: &[u8; 32]) -> Result<ssh_key::Signature> {
        let (status, data) = self.request_signature(key, digest)?;
        match status {
            piv::SW_OK => {}
            piv::SW_SECURITY_NOT_SATISFIED => {
                bail!("PIV signature refused: touch timed out or authorization expired")
            }
            piv::SW_AUTH_BLOCKED => bail!("PIV PIN is blocked"),
            status => bail!("PIV signing failed ({status:04X})"),
        }
        let der = piv::parse_general_auth(&data, 0x82)?;
        let signature = Signature::from_der(der).context("invalid DER PIV signature")?;
        key.public
            .verify_prehash(digest, &signature)
            .context("PIV signature does not match the requested key")?;
        Ok(signature.try_into()?)
    }
}
