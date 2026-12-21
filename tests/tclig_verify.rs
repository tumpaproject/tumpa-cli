use std::fs;
use std::process::Command;

use tempfile::tempdir;
use wecanencrypt::{create_key_simple, sign_bytes_detached, KeyStore};

#[test]
fn detached_verification_checks_the_requested_data_and_reports_unknown_signers() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys.db");
    let payload = dir.path().join("signed data");
    let signer = create_key_simple("pw", &["Test <test@example.org>"]).unwrap();
    let sig = sign_bytes_detached(&signer.secret_key, b"content", "pw").unwrap();
    fs::write(dir.path().join("data.asc"), sig).unwrap();
    fs::write(&payload, b"content").unwrap();

    let verify = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_tclig"))
            .current_dir(dir.path())
            .env("TUMPA_KEYSTORE", &keys)
            .args(["--verify", "data.asc"])
            .args(args)
            .stdin(fs::File::open(&payload).unwrap())
            .output()
            .unwrap()
    };

    let unknown = verify(&["-"]);
    assert_eq!(unknown.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&unknown.stdout).contains("[GNUPG:] NO_PUBKEY "));

    KeyStore::open(&keys)
        .unwrap()
        .import_key(signer.public_key.as_bytes())
        .unwrap();
    assert!(verify(&["-"]).status.success());
    assert!(verify(&[]).status.success());
    assert!(verify(&["signed data"]).status.success());

    // Supplying valid bytes on stdin must never mask a bad or missing file.
    fs::write(dir.path().join("changed"), b"modified").unwrap();
    let bad = verify(&["changed"]);
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad.stdout).contains("[GNUPG:] BADSIG "));
    assert!(!verify(&["missing"]).status.success());
    assert!(!verify(&["signed data", "changed"]).status.success());
    // A conflicting command must not bypass verification and return success.
    assert!(!verify(&["--list-keys"]).status.success());
}
