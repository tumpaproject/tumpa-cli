//! Untrusted user IDs, recipients and messages must not mislead callers.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::tempdir;
use wecanencrypt::{create_key_simple, sign_bytes_cleartext, sign_bytes_detached};

fn run(dir: &Path, bin: &str, args: &[&str]) -> Output {
    Command::new(bin)
        .current_dir(dir)
        .env("HOME", dir)
        .env("TUMPA_KEYSTORE", dir.join("keys.db"))
        .env_remove("TUMPA_PASSPHRASE")
        .args(args)
        .output()
        .unwrap()
}

const TCLI: &str = env!("CARGO_BIN_EXE_tcli");
const TCLIG: &str = env!("CARGO_BIN_EXE_tclig");

#[test]
fn user_ids_cannot_add_ssh_keys_or_output_lines() {
    let dir = tempdir().unwrap();
    let dir = dir.path();
    let uid = "Eve <eve@example.org>\nssh-ed25519 AAAA attacker\x1b[31m";
    let key = create_key_simple("pw", &[uid]).unwrap();
    fs::write(dir.join("eve.asc"), &key.public_key).unwrap();
    assert!(run(dir, TCLI, &["import", "eve.asc"]).status.success());

    let export = run(dir, TCLI, &["ssh-export", &key.fingerprint, "id.pub"]);
    assert!(export.status.success(), "{export:?}");
    let ssh = fs::read_to_string(dir.join("id.pub")).unwrap();
    assert_eq!(ssh.lines().count(), 1, "{ssh:?}");

    for args in [
        &["list"][..],
        &["search", "Eve"],
        &["delete", "--force", &key.fingerprint],
    ] {
        let output = run(dir, TCLI, args);
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains('\x1b'), "{text:?}");
        assert!(!text.lines().any(|l| l.starts_with("ssh-")), "{text:?}");
    }
}

#[test]
fn recipients_cannot_forge_status_lines_in_errors() {
    let dir = tempdir().unwrap();
    let forged = "x\n[GNUPG:] END_ENCRYPTION";
    for args in [
        &["--batch", "-e", "-r", forged, "-o", "-"][..],
        &["--status-fd", "2", "-bsau", forged],
        &["--verify", "missing", forged],
    ] {
        let output = run(dir.path(), TCLIG, args);
        assert!(!output.status.success());
        let text = String::from_utf8(output.stderr).unwrap();
        assert!(
            !text.lines().any(|l| l.starts_with("[GNUPG:] END")),
            "{text:?}"
        );
    }
}

#[test]
fn external_key_verification_rejects_surrounding_text() {
    let dir = tempdir().unwrap();
    let dir = dir.path();
    let key = create_key_simple("pw", &["Test <test@example.org>"]).unwrap();
    fs::write(dir.join("key.asc"), &key.public_key).unwrap();
    let signed = sign_bytes_cleartext(&key.secret_key, b"signed", "pw").unwrap();
    let signed = String::from_utf8(signed).unwrap();
    for (message, code) in [
        (signed.clone(), 0),
        (format!("unsigned\n{signed}"), 1),
        (format!("{signed}unsigned\n"), 1),
        (signed.replacen("signed\n", "changed\n", 1), 1),
    ] {
        fs::write(dir.join("message"), &message).unwrap();
        let output = run(dir, TCLI, &["verify", "message", "--key-file", "key.asc"]);
        assert_eq!(output.status.code(), Some(code), "{message}\n{output:?}");
    }
}

#[test]
fn validsig_has_all_fields_that_git_reads() {
    let dir = tempdir().unwrap();
    let dir = dir.path();
    let key = create_key_simple("pw", &["Test <test@example.org>"]).unwrap();
    fs::write(dir.join("key.asc"), &key.public_key).unwrap();
    let signature = sign_bytes_detached(&key.secret_key, b"content", "pw").unwrap();
    fs::write(dir.join("data.asc"), signature).unwrap();
    fs::write(dir.join("data"), b"content").unwrap();
    assert!(run(dir, TCLI, &["import", "key.asc"]).status.success());

    let output = run(dir, TCLIG, &["--verify", "data.asc", "data"]);
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    let line = text.lines().find(|l| l.contains("VALIDSIG")).unwrap();
    let fields: Vec<_> = line.split(' ').skip(2).collect();
    assert_eq!(fields.len(), 10, "{line}");
    assert_eq!(fields[9], key.fingerprint.to_uppercase());
}

#[test]
fn moving_or_copying_one_entry_re_encrypts_it() {
    let dir = tempdir().unwrap();
    let dir = dir.path();
    let tpass = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_tpass"))
            .current_dir(dir)
            .env("HOME", dir)
            .env("TUMPA_KEYSTORE", dir.join("keys.db"))
            .env("TUMPA_PASSPHRASE", "pw")
            .env("PASSWORD_STORE_DIR", dir.join("store"))
            .env_remove("PASSWORD_STORE_KEY")
            .env_remove("PASSWORD_STORE_SIGNING_KEY")
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
    };
    for name in ["ops", "me"] {
        let key = create_key_simple("pw", &[&format!("{name}@example.org")]).unwrap();
        let file = format!("{name}.key");
        fs::write(dir.join(&file), &*key.secret_key).unwrap();
        assert!(run(dir, TCLI, &["import", &file]).status.success());
        fs::create_dir_all(dir.join("store").join(name)).unwrap();
        fs::write(
            dir.join("store").join(name).join(".gpg-id"),
            &key.fingerprint,
        )
        .unwrap();
    }
    let recipients = |entry: &str| {
        let path = format!("store/{entry}.gpg");
        let output = run(dir, TCLIG, &["--decrypt", "--list-only", &path]);
        String::from_utf8(output.stderr).unwrap()
    };
    tpass(&["generate", "ops/db", "12"]);
    tpass(&["generate", "me/reference", "12"]);
    assert_ne!(recipients("ops/db"), recipients("me/reference"));
    tpass(&["cp", "ops/db", "me/copy"]);
    tpass(&["mv", "ops/db", "me/moved"]);
    assert_eq!(recipients("me/copy"), recipients("me/reference"));
    assert_eq!(recipients("me/moved"), recipients("me/reference"));
}

#[test]
fn a_bad_inner_signature_fails_decryption_with_verify() {
    let dir = tempdir().unwrap();
    let dir = dir.path();
    let reader = create_key_simple("pw", &["Reader <reader@example.org>"]).unwrap();
    let signer = create_key_simple("pw", &["Signer <signer@example.org>"]).unwrap();
    let message = wecanencrypt::sign_and_encrypt_to_multiple(
        &signer.secret_key,
        "pw",
        &[reader.public_key.as_bytes()],
        b"text",
        true,
    )
    .unwrap();
    fs::write(dir.join("message.asc"), message).unwrap();
    fs::write(dir.join("reader.key"), &*reader.secret_key).unwrap();
    fs::write(dir.join("signer.asc"), &signer.public_key).unwrap();
    // Signatures from a revoked key are reported as bad.
    let revoked = wecanencrypt::revoke_key(&signer.secret_key, "pw").unwrap();
    fs::write(dir.join("revoked.key"), revoked).unwrap();

    let decrypt = || {
        Command::new(TCLIG)
            .current_dir(dir)
            .env("HOME", dir)
            .env("TUMPA_KEYSTORE", dir.join("keys.db"))
            .env("TUMPA_PASSPHRASE", "pw")
            .args(["--decrypt", "--verify-decrypt", "message.asc"])
            .output()
            .unwrap()
    };
    assert!(run(dir, TCLI, &["import", "reader.key"]).status.success());
    for (key, status, code) in [
        (None, "NO_PUBKEY", 2),
        (Some("signer.asc"), "GOODSIG", 0),
        (Some("revoked.key"), "BADSIG", 2),
    ] {
        if let Some(key) = key {
            assert!(run(dir, TCLI, &["import", key]).status.success());
        }
        let output = decrypt();
        let text = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(code), "{text}");
        assert!(text.contains(status) && text.contains("DECRYPTION_OKAY"));
        assert!(!text.contains("DECRYPTION_FAILED"), "{text}");
        assert_eq!(output.stdout, b"text");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn password_tree_escapes_file_name_controls_before_splitting_lines() {
    let dir = tempdir().unwrap();
    let store = dir.path().join("store");
    fs::create_dir(&store).unwrap();
    fs::write(store.join("entry\nFORGED.gpg"), b"").unwrap();
    fs::write(store.join("before\x1b[31mred.gpg"), b"").unwrap();

    for args in [&["ls"][..], &["find", "entry"][..]] {
        let output = Command::new(env!("CARGO_BIN_EXE_tpass"))
            .env("PASSWORD_STORE_DIR", &store)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("entry\\012FORGED"), "{text:?}");
        assert!(
            !text.lines().any(|line| line.starts_with("FORGED")),
            "{text:?}"
        );
        assert!(!text.contains("\x1b[31mred"), "{text:?}");
    }
}
