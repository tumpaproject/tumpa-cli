mod keyring;

use keyring::read_keyring;
pub(crate) use keyring::KeyInput;
use std::collections::HashSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use libtumpa::verify::sanitize_uid_for_status;
use pgp::composed::{PublicOrSecret, SignedPublicKey};
use pgp::ser::Serialize;
use pgp::types::{Fingerprint, KeyDetails, KeyVersion, S2kParams, SecretParams, StringToKey, Tag};
use wecanencrypt::KeyStore;
use zeroize::Zeroizing;

use crate::cli::is_stdio;
use crate::gpg::{armor, io::read_input, primary_uid};
use crate::store;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Change {
    Imported,
    Updated(KeyCounts),
    Unchanged,
}

/// Components added to an existing certificate. GnuPG reports public
/// changes separately from the addition of corresponding secret packets.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct KeyCounts {
    pub uids: usize,
    pub subkeys: usize,
    pub signatures: usize,
    pub revocations: usize,
    pub secrets: usize,
}

impl KeyCounts {
    fn from_key(key: &PublicOrSecret) -> Self {
        let (details, public, secret) = match key {
            PublicOrSecret::Public(k) => (&k.details, &k.public_subkeys, &[][..]),
            PublicOrSecret::Secret(k) => {
                (&k.details, &k.public_subkeys, k.secret_subkeys.as_slice())
            }
        };
        let signatures = details.direct_signatures.len()
            + details
                .users
                .iter()
                .map(|u| u.signatures.len())
                .sum::<usize>()
            + details
                .user_attributes
                .iter()
                .map(|u| u.signatures.len())
                .sum::<usize>()
            + public.iter().map(|s| s.signatures.len()).sum::<usize>()
            + secret.iter().map(|s| s.signatures.len()).sum::<usize>();
        Self {
            uids: details.users.len() + details.user_attributes.len(),
            subkeys: public.len() + secret.len(),
            signatures,
            revocations: details.revocation_signatures.len(),
            secrets: local_secrets(key).count(),
        }
    }

    fn additions_since(&self, before: Self) -> Self {
        Self {
            uids: self.uids.saturating_sub(before.uids),
            subkeys: self.subkeys.saturating_sub(before.subkeys),
            signatures: self.signatures.saturating_sub(before.signatures),
            revocations: self.revocations.saturating_sub(before.revocations),
            secrets: self.secrets.saturating_sub(before.secrets),
        }
    }
}

pub(crate) struct ImportedKey {
    pub fingerprint: String,
    pub key_id: String,
    pub uid: String,
    pub change: Change,
    pub secret: bool,
}

#[derive(Default)]
pub(crate) struct KeyReadErrors {
    pub failed: usize,
    /// Readable inputs that did not yield any keys. A missing file is a
    /// separate I/O failure and does not produce GnuPG's NODATA record.
    pub no_data: usize,
}

impl KeyReadErrors {
    pub fn check(&self, action: &str) -> Result<()> {
        ensure!(self.failed == 0, "{} {action}(s) failed", self.failed);
        Ok(())
    }

    fn failure(&mut self, path: &Path, err: anyhow::Error) {
        eprintln!(
            "Failed to process key from {path:?}: {}",
            sanitize_uid_for_status(&format!("{err:#}"))
        );
        self.failed += 1;
    }
}

/// Import keys from files, directories, or stdin.
///
/// A path of `-` (or no paths at all) means read an OpenPGP keyring from
/// stdin. This makes `gpg --export | tcli import -` and
/// `tcli import <(gpg --export)` both work: the former via explicit
/// stdin, the latter via the `/dev/fd/N` path created by process
/// substitution. Each stream may contain multiple keys concatenated
/// (the default `gpg --export` shape) and every key in the stream is
/// imported or merged.
pub fn cmd_import(
    paths: &[PathBuf],
    recursive: bool,
    keystore_path: Option<&PathBuf>,
) -> Result<()> {
    let (keys, errors) = import_keys(paths, Some(recursive), keystore_path)?;
    let mut imported = 0;
    for key in &keys {
        let fp = &key.fingerprint;
        let uid = &key.uid;
        match key.change {
            Change::Imported => {
                println!("Imported {fp} ({uid})");
                imported += 1;
            }
            Change::Updated(_) => println!("Updated {fp} ({uid}) — merged new key data"),
            Change::Unchanged => println!("Unchanged {fp} ({uid}) — no new data"),
        }
    }
    println!(
        "Imported {} new, {} updated, {} failed.",
        imported,
        keys.len() - imported,
        errors.failed
    );
    errors.check("import")
}

pub(crate) fn import_keys(
    paths: &[PathBuf],
    recursive: Option<bool>,
    keystore_path: Option<&PathBuf>,
) -> Result<(Vec<ImportedKey>, KeyReadErrors)> {
    let keystore = store::open_keystore(keystore_path)?;
    let mut keys = Vec::new();
    let errors = read_keys(paths, recursive, |key| {
        keys.push(import_one_key(&keystore, key.for_import(&keystore)?)?);
        Ok(())
    });
    Ok((keys, errors))
}

/// Only tcli accepts directories. Continue after a bad file, armor block or
/// certificate so the caller can process the remaining keys before failing.
pub(crate) fn read_keys(
    paths: &[PathBuf],
    recursive: Option<bool>,
    mut process: impl FnMut(KeyInput) -> Result<()>,
) -> KeyReadErrors {
    let mut errors = KeyReadErrors::default();
    if paths.is_empty() {
        read_file(Path::new("-"), &mut process, &mut errors);
    }
    for path in paths {
        if let Some(recurse) = recursive.filter(|_| !is_stdio(path) && path.is_dir()) {
            if let Err(e) = read_dir(path, recurse, &mut process, &mut errors) {
                errors.failure(path, e);
            }
        } else {
            read_file(path, &mut process, &mut errors);
        }
    }
    errors
}

fn read_dir(
    dir: &Path,
    recursive: bool,
    process: &mut impl FnMut(KeyInput) -> Result<()>,
    errors: &mut KeyReadErrors,
) -> Result<()> {
    log::debug!("read_dir: scanning {:?} recursive={}", dir, recursive);
    let entries = std::fs::read_dir(dir).context(format!("Failed to read directory {:?}", dir))?;

    for entry in entries {
        let entry = entry?;
        let path = entry.path();

        if recursive && entry.file_type()?.is_dir() {
            read_dir(&path, recursive, process, errors)?;
        } else if path.is_file() && is_key_file(&path) {
            read_file(&path, process, errors);
        } else {
            log::trace!("read_dir: skipping {:?}", path);
        }
    }

    Ok(())
}

fn is_key_file(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("asc" | "gpg" | "pub" | "key" | "pgp")
    )
}

fn read_file(
    path: &Path,
    process: &mut impl FnMut(KeyInput) -> Result<()>,
    errors: &mut KeyReadErrors,
) {
    let data = match read_input(path) {
        Ok(data) => data,
        Err(e) => return errors.failure(path, e),
    };
    let mut found = false;
    let result = read_stream(&data, |key| match key.and_then(&mut *process) {
        Ok(()) => found = true,
        Err(e) => errors.failure(path, e),
    });
    if let Err(e) = result {
        errors.failure(path, e);
    }
    if !found {
        errors.no_data += 1;
    }
}

fn read_stream(data: &[u8], mut visit: impl FnMut(Result<KeyInput>)) -> Result<()> {
    if armor::is_binary(data) {
        return read_keyring(data, &mut visit);
    }
    for block in armor::blocks(data)? {
        let mut decoded = Zeroizing::new(Vec::new());
        if let Err(e) = armor::decode_into(block, &mut decoded, true)
            .and_then(|()| read_keyring(&decoded, &mut visit))
        {
            visit(Err(e));
        }
    }
    Ok(())
}

/// Check the bindings before indexing identities or merging an update.
/// A UID can also carry other people's certifications. Requiring every
/// signature to verify with the primary would reject those certificates.
pub(crate) fn checked_public_key(key: PublicOrSecret) -> Result<SignedPublicKey> {
    let key = into_public(key);
    let primary = &key.primary_key;
    let details = &key.details;
    if primary.version() == KeyVersion::V6
        || (details.users.is_empty() && details.user_attributes.is_empty())
    {
        ensure!(
            details
                .direct_signatures
                .iter()
                .chain(&details.revocation_signatures)
                .any(|sig| sig.verify_key(primary).is_ok()),
            "Missing or invalid primary key signature"
        );
    }
    for user in &details.users {
        ensure!(
            user.signatures.iter().any(|sig| sig
                .verify_certification(primary, Tag::UserId, &user.id)
                .is_ok()),
            "Missing or invalid user ID self-signature"
        );
    }
    for attr in &details.user_attributes {
        ensure!(
            attr.signatures.iter().any(|sig| sig
                .verify_certification(primary, Tag::UserAttribute, &attr.attr)
                .is_ok()),
            "Missing or invalid user attribute self-signature"
        );
    }
    for subkey in &key.public_subkeys {
        subkey
            .verify_bindings(primary)
            .context("Invalid subkey binding")?;
    }
    Ok(key)
}

fn import_one_key(keystore: &KeyStore, key: PublicOrSecret) -> Result<ImportedKey> {
    let secret = local_secrets(&key).next().is_some();
    let data = Zeroizing::new(key.to_bytes()?);
    checked_public_key(key)?;
    let info = wecanencrypt::parse_key_bytes(&data, false)?;
    let fp = &info.fingerprint;
    let present = keystore.contains(fp)?;
    let change = if present {
        match merge_and_reimport(keystore, fp, &data)? {
            Some(added) => Change::Updated(added),
            None => Change::Unchanged,
        }
    } else {
        keystore.import_key(&data)?;
        Change::Imported
    };
    Ok(ImportedKey {
        uid: primary_uid(&info),
        fingerprint: info.fingerprint,
        key_id: info.key_id,
        change,
        secret,
    })
}

/// GnuPG's --export-secret-subkeys leaves a GNU dummy (mode 1)
/// in place of unavailable material. Mode 2 denotes a card reference.
fn is_gnu_stub(params: &SecretParams) -> bool {
    let SecretParams::Encrypted(params) = params else {
        return false;
    };
    let s2k = match params.string_to_key_params() {
        S2kParams::Cfb { s2k, .. } | S2kParams::MalleableCfb { s2k, .. } => s2k,
        _ => return false,
    };
    matches!(s2k, StringToKey::Private { typ: 101, unknown }
        if matches!(unknown.as_ref(), [0, b'G', b'N', b'U', 1 | 2, ..]))
}

pub(crate) fn has_local_secret(params: &SecretParams) -> bool {
    match params {
        SecretParams::Plain(_) => true,
        SecretParams::Encrypted(p) => !is_gnu_stub(params) && !p.data().is_empty(),
    }
}

fn local_secrets(key: &PublicOrSecret) -> impl Iterator<Item = Fingerprint> + '_ {
    let secret = match key {
        PublicOrSecret::Secret(key) => Some(key),
        PublicOrSecret::Public(_) => None,
    };
    secret.into_iter().flat_map(|key| {
        let primary = &key.primary_key;
        has_local_secret(primary.secret_params())
            .then(|| primary.fingerprint())
            .into_iter()
            .chain(
                key.secret_subkeys
                    .iter()
                    .filter(|sk| has_local_secret(sk.key.secret_params()))
                    .map(|sk| sk.key.fingerprint()),
            )
    })
}

/// Keep only the fingerprints of locally available secrets for -K.
/// The public view alone cannot distinguish stubs from usable packets.
pub(crate) fn secret_listing(raw: Vec<u8>) -> Result<(SignedPublicKey, HashSet<Fingerprint>)> {
    let key = stored_key(&Zeroizing::new(raw))?;
    let available = local_secrets(&key).collect();
    Ok((into_public(key), available))
}

/// wecanencrypt retains the destination secret packets on a fingerprint
/// match. After its merge, fill only missing secrets, preserving all the
/// merged signatures and any real secret material already on disk.
fn restore_stubs(merged: &mut PublicOrSecret, incoming: &[u8]) -> Result<bool> {
    let PublicOrSecret::Secret(key) = merged else {
        return Ok(false);
    };
    if !is_gnu_stub(key.primary_key.secret_params())
        && !key
            .secret_subkeys
            .iter()
            .any(|sk| is_gnu_stub(sk.key.secret_params()))
    {
        return Ok(false);
    }
    let PublicOrSecret::Secret(update) = stored_key(incoming)? else {
        return Ok(false);
    };
    ensure!(
        key.primary_key.fingerprint() == update.primary_key.fingerprint(),
        "Mismatched primary key"
    );
    let mut changed = false;
    if is_gnu_stub(key.primary_key.secret_params())
        && has_local_secret(update.primary_key.secret_params())
    {
        key.primary_key = update.primary_key;
        changed = true;
    }
    for sub in &mut key.secret_subkeys {
        if is_gnu_stub(sub.key.secret_params()) {
            if let Some(real) = update.secret_subkeys.iter().find(|sk| {
                sk.key.fingerprint() == sub.key.fingerprint()
                    && has_local_secret(sk.key.secret_params())
            }) {
                sub.key = real.key.clone();
                changed = true;
            }
        }
    }
    Ok(changed)
}

/// Merge new key data into an existing keystore entry.
fn merge_and_reimport(
    keystore: &wecanencrypt::KeyStore,
    fingerprint: &str,
    new_data: &[u8],
) -> Result<Option<KeyCounts>> {
    let existing = Zeroizing::new(keystore.export_key(fingerprint)?);
    let mut merged = wecanencrypt::merge_keys(&existing, new_data).context("Key merge failed")?;
    let mut key = stored_key(&merged)?;
    if restore_stubs(&mut key, new_data)? {
        merged = Zeroizing::new(key.to_bytes()?);
    }
    if existing == merged {
        return Ok(None);
    }
    let added =
        KeyCounts::from_key(&key).additions_since(KeyCounts::from_key(&stored_key(&existing)?));
    keystore.import_key(&merged)?;
    Ok(Some(added))
}

fn stored_key(raw: &[u8]) -> Result<PublicOrSecret> {
    let (mut keys, _) = PublicOrSecret::from_reader_many(raw)?;
    let key = keys.next().context("No OpenPGP key in keystore entry")??;
    ensure!(keys.next().is_none(), "Multiple keys in one keystore entry");
    Ok(key)
}

/// Never pass the raw keystore blob to a public export writer: it can
/// contain both a secret primary key and secret subkeys.
pub(crate) fn public_key(raw: Vec<u8>) -> Result<SignedPublicKey> {
    let raw = Zeroizing::new(raw);
    Ok(into_public(stored_key(&raw)?))
}

fn into_public(key: PublicOrSecret) -> SignedPublicKey {
    match key {
        PublicOrSecret::Public(key) => key,
        PublicOrSecret::Secret(key) => key.to_public_key(),
    }
}

/// Export a public certificate. libtumpa's signer lookup only recognizes
/// v4 fingerprints. The keystore indexes both v4 and v6 fingerprints.
pub fn cmd_export(
    key_id: &str,
    binary: bool,
    output: Option<&PathBuf>,
    keystore_path: Option<&PathBuf>,
) -> Result<()> {
    let keystore = store::open_keystore(keystore_path)?;
    let id = key_id
        .strip_prefix("0x")
        .or_else(|| key_id.strip_prefix("0X"))
        .unwrap_or(key_id);
    let raw = if matches!(id.len(), 40 | 64) && id.bytes().all(|b| b.is_ascii_hexdigit()) {
        let fp = id.to_ascii_uppercase();
        if keystore.contains(&fp)? {
            keystore.export_key(&fp)?
        } else {
            keystore
                .find_by_subkey_fingerprint(&fp)?
                .with_context(|| format!("key not found: {key_id}"))?
        }
    } else {
        store::resolve_signer(&keystore, key_id)?.0
    };
    let key = public_key(raw)?;
    let data = if binary {
        key.to_bytes()?
    } else {
        key.to_armored_bytes(Default::default())?
    };
    if let Some(path) = output.filter(|p| !is_stdio(p)) {
        std::fs::write(path, &data)?;
        let fp = hex::encode_upper(key.fingerprint().as_bytes());
        eprintln!("Exported {fp} to {path:?}");
    } else {
        io::stdout().write_all(&data)?;
    }

    Ok(())
}

/// Show detailed information about a key.
pub fn cmd_info(key_id: &str, keystore_path: Option<&PathBuf>) -> Result<()> {
    let keystore = store::open_keystore(keystore_path)?;
    let (key_data, key_info) = store::resolve_signer(&keystore, key_id)?;
    print_key_info(&key_data, &key_info);

    // Append "Cards:" footer with every card linked to this cert. The
    // renderer returns an empty Vec (silent skip) when the key isn't
    // on any card. Read-only: looks at `card_keys` rows, never probes
    // PCSC. A DB-level failure here (locked SQLite, schema mismatch)
    // is propagated rather than swallowed — `tcli describe` returning
    // a misleading "no cards" footer would hide a real keystore
    // problem.
    let assocs = libtumpa::card::link::card_associations(&keystore, &key_info.fingerprint)
        .with_context(|| {
            format!(
                "failed to load card associations for key {}",
                key_info.fingerprint
            )
        })?;
    for line in crate::card_link::render_card_links_for_key(&assocs) {
        println!("{line}");
    }

    Ok(())
}

/// Show detailed information about a key file without importing it.
///
/// Parses the key bytes directly and reuses the same renderer as
/// `--info`. Accepts both armored and binary, and both public and
/// secret key files. Never touches the keystore.
pub fn cmd_desc(path: &Path) -> Result<()> {
    let key_data = std::fs::read(path).with_context(|| format!("Failed to read {:?}", path))?;
    let key_info = wecanencrypt::parse_key_bytes(&key_data, false)
        .with_context(|| format!("Failed to parse key from {:?}", path))?;
    print_key_info(&key_data, &key_info);
    Ok(())
}

/// Print detailed key information.
///
/// The actual rendering lives in `libtumpa::describe::format_key_info`
/// so the macOS Mail extension's "key details" sheet stays byte-for-byte
/// identical with `tcli describe` output.
fn print_key_info(key_data: &[u8], key_info: &wecanencrypt::KeyInfo) {
    print!(
        "{}",
        libtumpa::describe::format_key_info(key_data, key_info)
    );
}

/// Delete a key from the keystore.
pub fn cmd_delete(key_id: &str, force: bool, keystore_path: Option<&PathBuf>) -> Result<()> {
    let keystore = store::open_keystore(keystore_path)?;
    let (_key_data, key_info) = store::resolve_signer(&keystore, key_id)?;

    let uid = key_info
        .user_ids
        .first()
        .map(|u| sanitize_uid_for_status(&u.value))
        .unwrap_or_else(|| "<no UID>".to_string());

    if !force {
        eprint!(
            "Delete {} {} ({})? [y/N] ",
            if key_info.is_secret {
                "SECRET key"
            } else {
                "public key"
            },
            key_info.fingerprint,
            uid
        );
        io::stderr().flush()?;
        let mut response = String::new();
        io::stdin().read_line(&mut response)?;
        if !matches!(response.trim(), "y" | "Y") {
            println!("Aborted.");
            return Ok(());
        }
    }

    keystore.delete_key(&key_info.fingerprint)?;
    println!("Deleted {} ({})", key_info.fingerprint, uid);

    Ok(())
}

/// Search for keys by name or email.
pub fn cmd_search(query: &str, email: bool, keystore_path: Option<&PathBuf>) -> Result<()> {
    let keystore = store::open_keystore(keystore_path)?;

    let results = if email {
        keystore.search_by_email(query)?
    } else {
        keystore.search_by_uid(query)?
    };

    if results.is_empty() {
        println!("No keys found.");
        return Ok(());
    }

    for key in &results {
        let marker = if key.is_secret { "sec" } else { "pub" };
        let uid = key
            .user_ids
            .iter()
            .filter(|u| !u.revoked)
            .max_by_key(|u| u.is_primary)
            .or_else(|| key.user_ids.first())
            .map(|u| sanitize_uid_for_status(&u.value))
            .unwrap_or_else(|| "<no UID>".to_string());
        println!("{} {} {}", marker, key.fingerprint, uid);
    }

    println!("\n{} key(s) found.", results.len());

    Ok(())
}

/// Fetch and import a key via WKD.
pub fn cmd_fetch(email: &str, dry_run: bool, keystore_path: Option<&PathBuf>) -> Result<()> {
    eprintln!("Fetching key for {} via WKD...", email);

    let key_data = wecanencrypt::fetch_key_by_email(email)
        .context(format!("WKD lookup failed for {}", email))?;

    let key_info = wecanencrypt::parse_key_bytes(&key_data, false)?;

    print_key_info(&key_data, &key_info);

    if dry_run {
        return Ok(());
    }

    // Import or merge
    let keystore = store::open_keystore(keystore_path)?;
    let already_exists = keystore.contains(&key_info.fingerprint)?;

    let uid = key_info
        .user_ids
        .first()
        .map(|u| sanitize_uid_for_status(&u.value))
        .unwrap_or_else(|| "<no UID>".to_string());

    if already_exists {
        eprint!("\nKey already in keystore. Merge updates? [y/N] ");
    } else {
        eprint!("\nImport this key? [y/N] ");
    }
    io::stderr().flush()?;
    let mut response = String::new();
    io::stdin().read_line(&mut response)?;
    if !matches!(response.trim(), "y" | "Y") {
        println!("Aborted.");
        return Ok(());
    }

    if already_exists {
        match merge_and_reimport(&keystore, &key_info.fingerprint, &key_data) {
            Ok(Some(_)) => println!(
                "Updated {} ({}) — merged new signatures",
                key_info.fingerprint, uid
            ),
            Ok(None) => println!("Unchanged {} ({}) — no new data", key_info.fingerprint, uid),
            Err(e) => anyhow::bail!("Merge failed: {}", e),
        }
    } else {
        keystore.import_key(&key_data)?;
        println!("Imported {} ({})", key_info.fingerprint, uid);
    }

    Ok(())
}
