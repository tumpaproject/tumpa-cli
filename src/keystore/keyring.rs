//! Keep primary revocations out of rPGP's UID and subkey signature filters.
//! A GnuPG backup can append a revocation after the last subkey.
use anyhow::{ensure, Context, Result};
use pgp::composed::{PublicOrSecret, SignedPublicKeyParser, SignedSecretKeyParser};
use pgp::packet::{Packet, PacketParser, Signature, SignatureType};
use wecanencrypt::KeyStore;

use super::public_key;
use crate::store;

pub(crate) enum KeyInput {
    Certificate(Box<PublicOrSecret>),
    Revocation(Box<Signature>),
}

impl KeyInput {
    pub(crate) fn for_import(self, keystore: &KeyStore) -> Result<PublicOrSecret> {
        match self {
            Self::Certificate(key) => Ok(*key),
            Self::Revocation(sig) => {
                // Issuer metadata is just a lookup hint. Verify against the
                // actual primary before handing this update to the merger.
                let ids =
                    store::extract_issuer_ids(sig.config().context("Missing revocation issuer")?);
                let (raw, _) = store::resolve_from_issuer_ids(keystore, &ids)?
                    .context("No stored key for this revocation")?;
                let mut key = public_key(raw)?;
                sig.verify_key(&key.primary_key)
                    .context("Invalid key revocation")?;
                if !key.details.revocation_signatures.contains(&sig) {
                    key.details.revocation_signatures.push(*sig);
                }
                Ok(PublicOrSecret::Public(key))
            }
        }
    }
}

/// Buffer one certificate at a time. Never publish a partial certificate
/// while a trailing revocation or a packet error could still belong to it.
pub(super) fn read_keyring(data: &[u8], visit: &mut impl FnMut(Result<KeyInput>)) -> Result<()> {
    let mut packets = Vec::new();
    let mut revocations = Vec::new();
    let mut found = false;
    for packet in PacketParser::new(data) {
        match packet? {
            Packet::Marker(_) | Packet::Padding(_) | Packet::Trust(_) => continue,
            primary @ (Packet::PublicKey(_) | Packet::SecretKey(_)) => {
                if !packets.is_empty() {
                    visit(compose(
                        std::mem::take(&mut packets),
                        std::mem::take(&mut revocations),
                    ));
                }
                packets.push(primary);
            }
            Packet::Signature(sig) if sig.typ() == Some(SignatureType::KeyRevocation) => {
                if packets.is_empty() {
                    visit(Ok(KeyInput::Revocation(Box::new(sig))));
                } else {
                    revocations.push(sig);
                }
            }
            other => {
                ensure!(!packets.is_empty(), "Expected an OpenPGP primary key");
                packets.push(other);
            }
        }
        found = true;
    }
    ensure!(found, "No OpenPGP keys found");
    if !packets.is_empty() {
        visit(compose(packets, revocations));
    }
    Ok(())
}

fn compose(packets: Vec<Packet>, revocations: Vec<Signature>) -> Result<KeyInput> {
    let secret = matches!(packets.first(), Some(Packet::SecretKey(_)));
    let packets = packets.into_iter().map(Ok).peekable();
    let (mut key, mut remaining) = if secret {
        let mut parser = SignedSecretKeyParser::from_packets(packets);
        let key = parser.next().context("Missing secret key")??;
        (PublicOrSecret::Secret(key), parser.into_inner())
    } else {
        let mut parser = SignedPublicKeyParser::from_packets(packets);
        let key = parser.next().context("Missing public key")??;
        (PublicOrSecret::Public(key), parser.into_inner())
    };
    ensure!(
        remaining.next().is_none(),
        "Unexpected packets after OpenPGP key"
    );
    let (primary, details) = match &mut key {
        PublicOrSecret::Public(k) => (&k.primary_key, &mut k.details),
        PublicOrSecret::Secret(k) => (k.primary_key.public_key(), &mut k.details),
    };
    for sig in revocations {
        sig.verify_key(primary).context("Invalid key revocation")?;
        details.revocation_signatures.push(sig);
    }
    Ok(KeyInput::Certificate(Box::new(key)))
}
