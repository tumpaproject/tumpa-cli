use std::collections::HashSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::Result;
use jiff::Timestamp;
use libtumpa::verify::sanitize_uid_for_status;
use pgp::armor::{self, BlockType};
use pgp::composed::SignedPublicKey;
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::packet::{Signature, SignatureType};
use pgp::ser::Serialize;
use pgp::types::{Fingerprint, KeyDetails, KeyVersion, PublicParams, Tag};
use rsa_pgp::traits::PublicKeyParts;
use wecanencrypt::{KeyInfo, KeyStore, KeySummary, KeyType};

use super::io::write_output;
use crate::keystore::{
    checked_public_key, import_keys, public_key, read_keys, secret_listing, Change, KeyInput,
};
use crate::store;

/// Keep diagnostics off stdout so a pipe carries only the requested data
/// (or machine-readable status when explicitly requested).
pub fn import(
    paths: &[PathBuf],
    keystore_path: Option<&PathBuf>,
    quiet: bool,
    mut status: impl Write,
) -> Result<()> {
    let (keys, errors) = import_keys(paths, None, keystore_path)?;
    let total = keys.len();
    let mut imported = 0;
    let mut unchanged = 0;
    let (mut uids, mut subkeys, mut signatures, mut revocations) = (0, 0, 0, 0);
    let mut secret = 0;
    let mut new_secret = 0;
    for key in &keys {
        let fp = &key.fingerprint;
        let id = &key.key_id;
        let uid = &key.uid;
        let (reason, added_secret) = match &key.change {
            Change::Imported => {
                writeln!(status, "[GNUPG:] KEY_CONSIDERED {fp} 0")?;
                writeln!(status, "[GNUPG:] IMPORTED {id} {uid}")?;
                (1, key.secret)
            }
            Change::Updated(added) => {
                uids += added.uids;
                subkeys += added.subkeys;
                signatures += added.signatures;
                revocations += added.revocations;
                // IMPORT_OK is a bit mask: UID, signature and subkey
                // additions can all occur in a single merge.
                let mut reason = 0;
                if added.uids > 0 {
                    reason |= 2;
                }
                if added.signatures > 0 || added.revocations > 0 {
                    reason |= 4;
                }
                if added.subkeys > 0 {
                    reason |= 8;
                }
                (reason, added.secrets > 0)
            }
            Change::Unchanged => (0, false),
        };
        let action = match reason {
            0 => {
                unchanged += 1;
                "not changed"
            }
            1 => {
                imported += 1;
                "imported"
            }
            _ => "updated",
        };
        if !quiet {
            eprintln!("gpg: key {id}: public key \"{uid}\" {action}");
        }
        writeln!(status, "[GNUPG:] IMPORT_OK {reason} {fp}")?;
        if reason == 0 {
            writeln!(status, "[GNUPG:] KEY_CONSIDERED {fp} 0")?;
        }
        if key.secret {
            secret += 1;
            new_secret += usize::from(added_secret);
            let reason = if added_secret { 17 } else { 16 };
            writeln!(status, "[GNUPG:] IMPORT_OK {reason} {fp}")?;
            if !quiet && added_secret {
                eprintln!("gpg: key {id}: secret key imported");
            }
        }
    }
    if !quiet {
        eprintln!("gpg: Total number processed: {total}");
        for (label, count) in [
            ("imported", imported),
            ("unchanged", unchanged),
            ("updated", total - imported - unchanged),
            ("secret keys read", secret),
            ("secret keys imported", new_secret),
        ] {
            if count > 0 {
                eprintln!("gpg: {label:>22}: {count}");
            }
        }
    }
    for _ in 0..errors.no_data {
        writeln!(status, "[GNUPG:] NODATA 1")?;
    }
    writeln!(
        status,
        "[GNUPG:] IMPORT_RES {total} 0 {imported} 0 {unchanged} {uids} {subkeys} \
         {signatures} {revocations} {secret} {new_secret} {} 0 0 0",
        secret - new_secret
    )?;
    if errors.failed > 0 {
        writeln!(status, "{}", super::GENERAL_FAILURE)?;
    }
    errors.check("import")
}

/// Listing and export may match several keys, including expired and revoked
/// certificates. Resolve them independently of signing eligibility.
enum Selector {
    Id { hex: String, exact: bool },
    ExactUid(String),
    Mailbox { text: String, exact: bool },
    Contains(String),
    Empty,
}

impl Selector {
    fn parse(query: &str) -> Self {
        let query = query.trim();
        if query.is_empty() {
            return Self::Empty;
        }
        if let Some(uid) = query.strip_prefix('=') {
            return Self::ExactUid(uid.to_owned());
        }
        if let Some(mail) = query.strip_prefix('<').and_then(|q| q.strip_suffix('>')) {
            return Self::Mailbox {
                text: mail.to_lowercase(),
                exact: true,
            };
        }
        if let Some(part) = query.strip_prefix('@') {
            return Self::Mailbox {
                text: part.to_lowercase(),
                exact: false,
            };
        }
        let id = query.strip_suffix('!').unwrap_or(query);
        let id = id
            .strip_prefix("0x")
            .or_else(|| id.strip_prefix("0X"))
            .unwrap_or(id);
        // Accept grouped fingerprints copied from --fingerprint.
        let hex = id.replace(' ', "").to_ascii_uppercase();
        if matches!(hex.len(), 8 | 16 | 40 | 64) && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Self::Id {
                hex,
                exact: query.ends_with('!'),
            };
        }
        Self::Contains(query.strip_prefix('*').unwrap_or(query).to_lowercase())
    }

    fn matches_id(&self, id: &str, fingerprint: &str) -> bool {
        let Self::Id { hex, .. } = self else {
            return false;
        };
        fingerprint == hex || id == hex || (hex.len() == 8 && id.ends_with(hex))
    }

    fn matches(&self, key: &KeySummary) -> bool {
        match self {
            // The keystore's subkey index includes the primary key ID.
            Self::Id { hex, .. } => {
                key.fingerprint == *hex
                    || key
                        .subkeys
                        .iter()
                        .any(|sk| self.matches_id(&sk.key_id, &sk.fingerprint))
            }
            Self::ExactUid(uid) => key.user_ids.iter().any(|u| u.uid == *uid),
            Self::Contains(part) => key
                .user_ids
                .iter()
                .any(|u| u.uid.to_lowercase().contains(part)),
            Self::Mailbox { text, exact } => key
                .user_ids
                .iter()
                .filter_map(|u| u.email.as_deref())
                .any(|mail| {
                    if *exact {
                        mail.to_lowercase() == *text
                    } else {
                        !text.is_empty() && mail.to_lowercase().contains(text)
                    }
                }),
            Self::Empty => false,
        }
    }
}

/// Match against indexed metadata first. A filtered listing or export
/// should not have to parse every certificate in the database.
fn select_keys(store: &KeyStore, queries: &[Selector], secret: bool) -> Result<Vec<KeySummary>> {
    let mut keys = store.list_keys_summary()?;
    keys.retain(|key| {
        (!secret || key.is_secret) && (queries.is_empty() || queries.iter().any(|q| q.matches(key)))
    });
    Ok(keys)
}

fn export_keys(store: &KeyStore, queries: &[String]) -> Result<Vec<SignedPublicKey>> {
    let get = |fp: &str| public_key(store.export_key(fp)?);
    if queries.is_empty() {
        return store
            .list_fingerprints()?
            .iter()
            .map(|fp| get(fp))
            .collect();
    }
    let selectors: Vec<_> = queries.iter().map(|q| Selector::parse(q)).collect();
    let mut keys = Vec::new();
    for info in select_keys(store, &selectors, false)? {
        let mut key = get(&info.fingerprint)?;
        // A trailing '!' selects a specific key packet. A whole-certificate
        // match in the same request already includes all of its subkeys.
        let whole = selectors
            .iter()
            .any(|q| !matches!(q, Selector::Id { exact: true, .. }) && q.matches(&info));
        if !whole {
            key.public_subkeys.retain(|sk| {
                let id = hex::encode_upper(sk.legacy_key_id().as_ref());
                let fp = hex::encode_upper(sk.fingerprint().as_bytes());
                selectors.iter().any(|q| q.matches_id(&id, &fp))
            });
        }
        keys.push(key);
    }
    Ok(keys)
}

/// GnuPG exports one packet stream (one armor envelope for all matches).
pub fn export(
    queries: &[String],
    keystore_path: Option<&PathBuf>,
    armored: bool,
    output: &Path,
    overwrite: bool,
    quiet: bool,
    mut status: impl Write,
) -> Result<()> {
    let store = store::open_keystore(keystore_path)?;
    let keys = export_keys(&store, queries)?;
    let count = keys.len();
    if count == 0 && !quiet {
        eprintln!("gpg: WARNING: nothing exported");
    }
    write_output(output, overwrite, |mut out| {
        if count > 0 {
            if armored {
                armor::write(&keys, BlockType::PublicKey, &mut out, None, false)?;
            } else {
                keys.to_writer(&mut out)?;
            }
        }
        Ok(())
    })?;
    for key in &keys {
        let fp = hex::encode_upper(key.fingerprint().as_bytes());
        writeln!(status, "[GNUPG:] EXPORTED {fp}")?;
    }
    writeln!(status, "[GNUPG:] EXPORT_RES {count} 0 {count}")?;
    Ok(())
}

/// Preserve the UID while keeping field separators, escape sequences and
/// control characters out of GnuPG's line-oriented colon format.
fn sanitize_uid(uid: &str) -> String {
    let mut escaped = String::new();
    for c in uid.chars() {
        if c.is_control() || matches!(c, ':' | '\\') {
            for byte in c.encode_utf8(&mut [0; 4]).bytes() {
                escaped.push_str(&format!("\\x{byte:02x}"));
            }
        } else {
            escaped.push(c);
        }
    }
    escaped
}

/// GnuPG colon-format validity character for the primary key.
///
/// Mirrors the subset of GPG's validity codes our consumers actually
/// check for — `r` revoked, `e` expired, `-` otherwise (unknown / OK,
/// since we don't compute owner trust). PGP/MIME callers (Tumpa Mail's
/// `ColonListingParser`) and `pass` both rely on `e`/`r` to skip
/// unusable keys at compose time; emitting `-` for an expired or
/// revoked key makes the caller think the key is fine, then the actual
/// encrypt fails with `INV_RECP` once `store::ensure_key_usable_*`
/// runs server-side. The validity field exists precisely to give the
/// caller a chance to filter unusable keys *before* the encrypt
/// attempt, so it must be honest.
fn primary_validity(is_revoked: bool, expiration_time: Option<Timestamp>) -> &'static str {
    if is_revoked {
        return "r";
    }
    if let Some(exp) = expiration_time {
        if exp <= Timestamp::now() {
            return "e";
        }
    }
    "-"
}

/// GnuPG colon-format validity character for a subkey.
///
/// A revoked primary invalidates every subkey. Expiration uses the
/// individual subkey's timestamp.
fn subkey_validity(is_revoked: bool, expiration_time: Option<Timestamp>) -> &'static str {
    primary_validity(is_revoked, expiration_time)
}

/// Display capabilities from the certificate, independently of the local
/// backend's ability to use a given algorithm or unlock its secret packet.
fn primary_capabilities(key: &KeyInfo, cert: &SignedPublicKey, colons: bool) -> String {
    let now = Timestamp::now().as_second();
    let live = |sig: &Signature| {
        sig.created().is_some_and(|created| {
            let age = now - i64::from(created.as_secs());
            age >= 0
                && sig
                    .signature_expiration_time()
                    .and_then(|d| d.as_secs())
                    .is_none_or(|duration| age < i64::from(duration))
        })
    };
    let primary = &cert.primary_key;
    // KeyInfo and the certificate are in packet order. Only consider the
    // latest live self-certification for each non-revoked identity.
    let uid_signature = || {
        cert.details
            .users
            .iter()
            .zip(&key.user_ids)
            .filter(|(_, uid)| !uid.revoked)
            .filter_map(|(user, _)| {
                user.signatures
                    .iter()
                    .filter(|sig| {
                        sig.is_certification() && sig.typ() != Some(SignatureType::CertRevocation)
                    })
                    .filter(|sig| {
                        live(sig)
                            && sig
                                .verify_certification(primary, Tag::UserId, &user.id)
                                .is_ok()
                    })
                    .max_by_key(|sig| sig.created())
            })
            .max_by_key(|sig| (sig.is_primary(), sig.created()))
    };
    let direct = || {
        cert.details
            .direct_signatures
            .iter()
            .filter(|sig| {
                sig.typ() == Some(SignatureType::Key)
                    && live(sig)
                    && sig.verify_key(primary).is_ok()
            })
            .max_by_key(|sig| sig.created())
    };
    let signature = if primary.version() == KeyVersion::V6 {
        direct()
    } else {
        uid_signature().or_else(direct)
    };
    let Some(sig) = signature else {
        return String::new();
    };
    let flags = sig.key_flags();
    let mut caps = String::new();
    if flags.sign() {
        caps.push('s');
    }
    if flags.certify() {
        caps.push('c');
    }
    if flags.encrypt_comms() || flags.encrypt_storage() {
        // GnuPG lists encryption first in field 12, but after SC in [SCE].
        if colons {
            caps.insert(0, 'e');
        } else {
            caps.push('e');
        }
    }
    if flags.authentication() {
        caps.push('a');
    }
    caps
}

fn capability(kind: KeyType) -> &'static str {
    match kind {
        KeyType::Encryption => "e",
        KeyType::Signing => "s",
        KeyType::Authentication => "a",
        KeyType::Certification => "c",
        _ => "",
    }
}

fn format_fingerprint(fingerprint: &str, grouped: bool) -> String {
    if !grouped {
        return fingerprint.to_ascii_uppercase();
    }
    let mut result = String::new();
    for (i, c) in fingerprint.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            result.push(' ');
            if i == fingerprint.len() / 2 {
                result.push(' ');
            }
        }
        result.push(c.to_ascii_uppercase());
    }
    result
}

/// GnuPG's display name, field 3 (bits) and field 4 (OpenPGP algorithm).
/// Read the packet for the exact curve and key size; the keystore summary
/// groups several distinct curves under ECDH or ECDSA.
fn algorithm(packet: &impl KeyDetails) -> (String, usize, u8) {
    let curve = |c: ECCCurve| {
        (
            c.alias().unwrap_or(c.name()).to_owned(),
            usize::from(c.nbits()),
        )
    };
    let (name, bits) = match packet.public_params() {
        PublicParams::RSA(rsa) => {
            let bits = rsa.key.n().bit_width() as usize;
            (format!("rsa{bits}"), bits)
        }
        PublicParams::DSA(dsa) => {
            let bits = dsa.key.components().p().bit_width() as usize;
            (format!("dsa{bits}"), bits)
        }
        PublicParams::ECDSA(p) => curve(p.curve()),
        PublicParams::ECDH(p) => curve(p.curve_params.curve()),
        PublicParams::EdDSALegacy(p) => curve(p.curve()),
        PublicParams::Ed25519(_) => ("ed25519".into(), 255),
        PublicParams::X25519(_) => ("x25519".into(), 255),
        PublicParams::Ed448(_) => ("ed448".into(), 448),
        PublicParams::X448(_) => ("x448".into(), 448),
        PublicParams::Elgamal(_) => ("elg".into(), 0),
        _ => ("unknown".into(), 0),
    };
    (name, bits, packet.algorithm().into())
}

fn validity_note(revoked: bool, expiration: Option<Timestamp>) -> String {
    if revoked {
        return " [revoked]".into();
    }
    let Some(expiration) = expiration else {
        return String::new();
    };
    let state = if expiration <= Timestamp::now() {
        "expired"
    } else {
        "expires"
    };
    format!(" [{state}: {}]", expiration.strftime("%F"))
}

/// Inspect the supplied certificates without opening a keystore.
pub fn show_keys(paths: &[PathBuf], listing: KeyListing, mut status: impl Write) -> Result<()> {
    let mut out = io::stdout().lock();
    let errors = read_keys(paths, None, |input| {
        let KeyInput::Certificate(key) = input else {
            anyhow::bail!("Cannot show a standalone revocation without its certificate");
        };
        let secret = key.is_secret();
        let certificate = checked_public_key(*key)?;
        let info = wecanencrypt::parse_key_bytes(&certificate.to_bytes()?, true)?;
        listing.write(&mut out, &info, &certificate, secret, KeySource::File)
    });
    for _ in 0..errors.no_data {
        writeln!(status, "[GNUPG:] NODATA 1")?;
    }
    if errors.failed > 0 {
        writeln!(status, "{}", super::GENERAL_FAILURE)?;
    }
    errors.check("key listing")
}

/// Plain --list-keys keeps tclig's historical colon format. --fingerprint
/// adds a human-readable mode; repeating it also prints subkey fingerprints.
pub fn list_keys(
    queries: &[String],
    secret: bool,
    fingerprints: u8,
    with_colons: bool,
    keystore_path: Option<&PathBuf>,
    mut status: impl Write,
) -> Result<()> {
    let store = store::open_keystore(keystore_path)?;
    let selectors: Vec<_> = queries.iter().map(|q| Selector::parse(q)).collect();
    let keys = select_keys(&store, &selectors, secret)?;
    if !queries.is_empty() && keys.is_empty() {
        let kind = if secret { "secret" } else { "public" };
        let code = if secret { 17 } else { 9 };
        writeln!(status, "[GNUPG:] ERROR keylist.getkey {code}")?;
        writeln!(status, "{}", super::GENERAL_FAILURE)?;
        anyhow::bail!("error reading key: No {kind} key");
    }
    let mut out = io::stdout().lock();
    let listing = KeyListing {
        colons: with_colons || fingerprints == 0,
        grouped: true,
        subkey_fingerprints: fingerprints > 1,
    };
    for summary in keys {
        let (raw, key) = store.get_key(&summary.fingerprint)?;
        let (certificate, available) = if secret {
            secret_listing(raw)?
        } else {
            (public_key(raw)?, HashSet::new())
        };
        if !queries.is_empty() {
            writeln!(status, "[GNUPG:] KEY_CONSIDERED {} 0", key.fingerprint)?;
        }
        listing.write(
            &mut out,
            &key,
            &certificate,
            secret,
            KeySource::Keystore(available),
        )?;
    }
    Ok(())
}

pub struct KeyListing {
    pub colons: bool,
    pub grouped: bool,
    pub subkey_fingerprints: bool,
}

enum KeySource {
    File,
    Keystore(HashSet<Fingerprint>),
}

impl KeySource {
    // File inspection does not consult the user's keystore. Mark its
    // secret packets as unavailable, just as GnuPG does in an empty home.
    fn markers(&self, secret: bool, packet: &impl KeyDetails) -> (&'static str, &'static str) {
        if !secret {
            (" ", "")
        } else if matches!(self, Self::Keystore(local) if local.contains(&packet.fingerprint())) {
            (" ", "::+:")
        } else {
            ("#", "::#:")
        }
    }
}

impl KeyListing {
    fn write(
        &self,
        out: &mut impl Write,
        key: &KeyInfo,
        certificate: &SignedPublicKey,
        secret: bool,
        source: KeySource,
    ) -> Result<()> {
        let (primary, sub) = if secret {
            ("sec", "ssb")
        } else {
            ("pub", "sub")
        };
        let uid_validity = match source {
            KeySource::File => "",
            KeySource::Keystore(_) => "[ unknown]",
        };
        let (marker, token) = source.markers(secret, &certificate.primary_key);
        let fingerprint = |fp: &str| format_fingerprint(fp, self.grouped);
        let colons = self.colons;
        let (name, bits, algo) = algorithm(&certificate.primary_key);
        let caps = primary_capabilities(key, certificate, colons);
        let validity = primary_validity(key.is_revoked, key.expiration_time);
        if colons {
            let expiry = key
                .expiration_time
                .map(|t| t.as_second().to_string())
                .unwrap_or_default();
            writeln!(
                out,
                "{primary}:{validity}:{bits}:{algo}:{}:{}:{expiry}:::::{caps}:{token}",
                key.key_id.to_ascii_uppercase(),
                key.creation_time.as_second()
            )?;
            writeln!(out, "fpr:::::::::{}:", key.fingerprint.to_ascii_uppercase())?;
        } else {
            writeln!(
                out,
                "{primary}{marker}  {name} {} [{}]{}",
                key.creation_time.strftime("%F"),
                caps.to_ascii_uppercase(),
                validity_note(key.is_revoked, key.expiration_time)
            )?;
            writeln!(out, "      {}", fingerprint(&key.fingerprint))?;
        }
        let mut users: Vec<_> = key.user_ids.iter().collect();
        if matches!(source, KeySource::File) {
            users.sort_by_key(|uid| !uid.is_primary);
        }
        for uid in users {
            let revoked = key.is_revoked || uid.revoked;
            if colons {
                let validity = if revoked { "r" } else { "-" };
                writeln!(out, "uid:{validity}::::::::{}:", sanitize_uid(&uid.value))?;
            } else {
                let uid_validity = if revoked { "[ revoked]" } else { uid_validity };
                writeln!(
                    out,
                    "uid           {uid_validity:10} {}",
                    sanitize_uid_for_status(&uid.value)
                )?;
            }
        }
        // Include expired and revoked subkeys so metadata stays in packet order.
        for (sk, packet) in key.subkeys.iter().zip(&certificate.public_subkeys) {
            let (marker, token) = source.markers(secret, packet);
            let (name, bits, algo) = algorithm(packet);
            let caps = capability(sk.key_type);
            let revoked = key.is_revoked || sk.is_revoked;
            if colons {
                let validity = subkey_validity(revoked, sk.expiration_time);
                let expiry = sk
                    .expiration_time
                    .map(|t| t.as_second().to_string())
                    .unwrap_or_default();
                writeln!(
                    out,
                    "{sub}:{validity}:{bits}:{algo}:{}:{}:{expiry}:::::{caps}:{token}",
                    sk.key_id.to_ascii_uppercase(),
                    sk.creation_time.as_second()
                )?;
                writeln!(out, "fpr:::::::::{}:", sk.fingerprint.to_ascii_uppercase())?;
            } else {
                writeln!(
                    out,
                    "{sub}{marker}  {name} {} [{}]{}",
                    sk.creation_time.strftime("%F"),
                    caps.to_ascii_uppercase(),
                    validity_note(revoked, sk.expiration_time)
                )?;
                if self.subkey_fingerprints {
                    writeln!(out, "      {}", fingerprint(&sk.fingerprint))?;
                }
            }
        }
        if !colons {
            writeln!(out)?;
        }
        Ok(())
    }
}

pub fn list_keys_colon(key_ids: &[String], keystore_path: Option<&PathBuf>) -> Result<()> {
    list_keys(key_ids, false, 0, true, keystore_path, io::sink())
}

pub fn list_secret_keys_colon(keystore_path: Option<&PathBuf>) -> Result<()> {
    list_keys(&[], true, 0, true, keystore_path, io::sink())
}

/// Output empty config (GPG --list-config --with-colons).
///
/// `pass` uses this to expand GPG groups. We don't support groups,
/// so return empty output.
pub fn list_config() -> Result<()> {
    // No groups defined -- pass will treat recipient IDs as literal key IDs
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::SignedDuration;

    #[test]
    fn primary_validity_handles_revoked_expired_and_ok() {
        let now = Timestamp::now();
        // Revoked beats everything else.
        assert_eq!(primary_validity(true, None), "r");
        assert_eq!(
            primary_validity(true, Some(now + SignedDuration::from_hours(30 * 24))),
            "r"
        );
        // Expired key with past expiration_time.
        assert_eq!(
            primary_validity(false, Some(now - SignedDuration::from_hours(24))),
            "e"
        );
        // Future expiration_time.
        assert_eq!(
            primary_validity(false, Some(now + SignedDuration::from_hours(30 * 24))),
            "-"
        );
        // No expiration set.
        assert_eq!(primary_validity(false, None), "-");
    }

    #[test]
    fn primary_validity_treats_now_as_expired() {
        // A key whose expiration time is exactly now is no longer
        // usable. Lean on the inclusive `<=` boundary.
        let exp = Timestamp::now();
        assert_eq!(primary_validity(false, Some(exp)), "e");
    }

    /// A UID containing `:` would shift fields in the colon-delimited
    /// listing and let an attacker forge capabilities / key-id slots
    /// for downstream parsers (Mail's `ColonListingParser`, `pass`'s
    /// awk pipelines). Escape the delimiters just as GnuPG does.
    #[test]
    fn sanitize_uid_escapes_colons_backslashes_and_control_chars() {
        let uid = "Evil <x@y>:e:0:0:DEADBEEF\n[GNUPG:] FORGED";
        let cleaned = sanitize_uid(uid);
        assert!(
            !cleaned.contains(':'),
            "colon must be stripped: {cleaned:?}"
        );
        assert!(
            !cleaned.contains('\n'),
            "newline must be stripped: {cleaned:?}"
        );
        assert_eq!(
            cleaned,
            r"Evil <x@y>\x3ae\x3a0\x3a0\x3aDEADBEEF\x0a[GNUPG\x3a] FORGED"
        );
        assert_eq!(sanitize_uid(r"A:B \x3a β"), r"A\x3aB \x5cx3a β");
    }

    #[test]
    fn subkey_validity_uses_subkey_fields() {
        // Subkey expired but primary is fine — subkey listing must
        // surface the subkey's own validity, not the primary's, so
        // recipient pickers (like Tumpa Mail's compose UI) skip the
        // subkey rather than greenlighting an encrypt that will fail.
        let past = Timestamp::now() - SignedDuration::from_hours(7 * 24);
        assert_eq!(subkey_validity(false, Some(past)), "e");
        assert_eq!(subkey_validity(true, Some(past)), "r");
    }
}
