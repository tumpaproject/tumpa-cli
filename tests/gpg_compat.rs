//! Exercise the actual command-line parsers, streams and keystore paths.
//! Fixtures are test keys from this repository. No user's keystore is used.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use pgp::composed::PublicOrSecret;
use pgp::packet::{Packet, PacketParser, PacketTrait, SignatureType};
use pgp::types::KeyDetails;
use tempfile::tempdir;

const SECRET: &[u8] = include_bytes!("keys/v4_x25519_cs_primary.asc");
const SECRET_FP: &str = "605D5E93B30357B5F15378D3102F0E908B001D4F";
const PUBLIC: &[u8] = include_bytes!("keys/public.asc");
const PUBLIC_FP: &str = "F4F388BBB194925AE301F844C52B42177857DD79";
const SUB_FP: &str = "102EBD23BD5D2D340FBBDE0ADFD1C55926648D2F";

fn command(dir: &Path, bin: &str) -> Command {
    let mut cmd = Command::new(bin);
    cmd.current_dir(dir)
        .env("HOME", dir)
        .env("TUMPA_KEYSTORE", dir.join("test.db"))
        .env_remove("TUMPA_PASSPHRASE")
        .env_remove("TUMPA_DIR")
        .env_remove("GNUPGHOME");
    cmd
}

fn run(cmd: &mut Command, input: &[u8]) -> Output {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let write = child.stdin.take().unwrap().write_all(input);
    let output = child.wait_with_output().unwrap();
    // A usage error can terminate the child before it reads stdin.
    if let Err(e) = write {
        assert!(
            !output.status.success() && e.kind() == std::io::ErrorKind::BrokenPipe,
            "{e}"
        );
    }
    output
}

fn success(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn tcli(dir: &Path, args: &[&str], input: &[u8]) -> Output {
    run(command(dir, env!("CARGO_BIN_EXE_tcli")).args(args), input)
}

fn tclig(dir: &Path, args: &[&str], input: &[u8]) -> Output {
    run(command(dir, env!("CARGO_BIN_EXE_tclig")).args(args), input)
}

fn assert_public_only(binary: &[u8], count: usize) {
    let mut primary = 0;
    let mut subkeys = 0;
    for packet in PacketParser::new(binary) {
        match packet.unwrap() {
            Packet::PublicKey(_) => primary += 1,
            Packet::PublicSubkey(_) => subkeys += 1,
            Packet::SecretKey(_) | Packet::SecretSubkey(_) => panic!("exported secret material"),
            _ => {}
        }
    }
    assert_eq!(primary, count);
    assert!(subkeys >= count, "lost public subkeys");
}

#[test]
fn tcli_exports_only_public_packets_even_for_a_secret_key() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    success(tcli(home, &["import", "-"], SECRET));
    let binary = success(tcli(home, &["export", "--binary", SECRET_FP], b""));
    assert_public_only(&binary, 1);
    let armor = success(tcli(home, &["export", SECRET_FP], b""));
    assert!(armor.starts_with(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"));
    let (mut keys, _) = PublicOrSecret::from_reader_many(&armor[..]).unwrap();
    assert!(keys.next().unwrap().unwrap().is_public());
    assert!(keys.next().is_none());
}

#[test]
fn encryption_status_tracks_recipients_and_successful_output() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    success(tclig(home, &["--import"], PUBLIC));
    let encrypt = |output: &str| {
        tclig(
            home,
            &["--status-fd", "1", "-e", "-r", SUB_FP, "-o", output],
            b"message",
        )
    };
    let begin = format!("[GNUPG:] KEY_CONSIDERED {PUBLIC_FP} 0\n[GNUPG:] BEGIN_ENCRYPTION 2 9\n");
    let status = success(encrypt("message.gpg"));
    assert_eq!(
        status,
        format!("{begin}[GNUPG:] END_ENCRYPTION\n").as_bytes()
    );
    assert!(!fs::read(home.join("message.gpg")).unwrap().is_empty());

    let failed = encrypt("missing/message.gpg");
    assert!(!failed.status.success());
    assert_eq!(failed.stdout, begin.as_bytes());
    let default = tclig(home, &["-e", "-r", PUBLIC_FP], b"message");
    assert!(default.stderr.is_empty());
    assert!(!success(default).is_empty());
}

#[test]
fn v6_fingerprints_and_key_ids_select_the_same_public_certificate() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let key = wecanencrypt::create_key_v6_simple(
        "",
        &["V6 Test <v6@example.invalid>"],
        wecanencrypt::CipherSuite::Cv25519Modern,
    )
    .unwrap();
    let fp = &key.fingerprint;
    assert_eq!(fp.len(), 64);
    // V6 key IDs use the first eight octets of the fingerprint.
    let id = &fp[..16];
    success(tclig(home, &["--import"], &key.secret_key));
    let listing = success(tclig(
        home,
        &["--with-colons", "--fingerprint", "-K", id],
        b"",
    ));
    let listing = String::from_utf8(listing).unwrap();
    assert_eq!(listing.lines().next().unwrap().split(':').nth(4), Some(id));
    assert!(listing.contains(&format!("fpr:::::::::{fp}:")));
    let status = success(tclig(
        home,
        &["--status-fd", "1", "-e", "-r", fp, "-o", "v6.gpg"],
        b"message",
    ));
    assert!(status.ends_with(b"[GNUPG:] BEGIN_ENCRYPTION 0 9 2\n[GNUPG:] END_ENCRYPTION\n"));
    let public = success(tclig(home, &["--export", fp], b""));
    assert_public_only(&public, 1);
    assert_eq!(success(tclig(home, &["--export", id], b"")), public);
    let subkey = listing
        .lines()
        .filter(|s| s.starts_with("fpr:"))
        .nth(1)
        .unwrap()
        .split(':')
        .nth(9)
        .unwrap();
    assert_eq!(subkey.len(), 64);
    assert_eq!(
        success(tclig(home, &["--export", &subkey[..16]], b"")),
        public
    );
    for selector in [fp.as_str(), id, subkey, &format!("0x{}", fp.to_lowercase())] {
        assert_eq!(
            success(tcli(home, &["export", "--binary", selector], b"")),
            public
        );
    }
}

#[test]
fn primary_revocations_survive_import_inspection_and_public_export() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let key = wecanencrypt::create_key_simple("", &["Test <test@example.invalid>"]).unwrap();
    let public = success(tclig(home, &["--dearmor"], key.public_key.as_bytes()));
    assert_public_only(&public, 1);
    let revoked = wecanencrypt::revoke_key(&key.secret_key, "").unwrap();
    let mut revocation = Vec::new();
    for packet in PacketParser::new(revoked.as_slice()) {
        if let Packet::Signature(sig) = packet.unwrap() {
            if sig.typ() == Some(SignatureType::KeyRevocation) {
                sig.to_writer_with_header(&mut revocation).unwrap();
            }
        }
    }
    assert!(!revocation.is_empty());
    let bundle = [public.as_slice(), &revocation].concat();
    let listing = success(tclig(home, &["--show-keys", "--with-colons"], &bundle));
    assert!(listing.starts_with(b"pub:r:"));
    assert!(!tclig(home, &["--show-keys"], &revocation).status.success());
    assert!(!home.join("test.db").exists());

    for (binary, flag) in [
        (env!("CARGO_BIN_EXE_tcli"), "import"),
        (env!("CARGO_BIN_EXE_tclig"), "--import"),
    ] {
        let import = |dir: &Path, input: &[u8]| run(command(dir, binary).arg(flag), input);
        let empty = tempdir().unwrap();
        let home = empty.path();
        assert!(!import(home, &revocation).status.success());
        let unrelated = success(tclig(home, &["--dearmor"], PUBLIC));
        let mismatched = [unrelated.as_slice(), &revocation].concat();
        assert!(!import(home, &mismatched).status.success());
        assert!(success(tclig(home, &["--export"], b"")).is_empty());

        for input in [&bundle, &revoked] {
            let fresh = tempdir().unwrap();
            success(import(fresh.path(), input));
            let export = success(tclig(fresh.path(), &["--export"], b""));
            assert_public_only(&export, 1);
            assert!(
                wecanencrypt::parse_key_bytes(&export, true)
                    .unwrap()
                    .is_revoked
            );
        }

        success(import(home, &key.secret_key));
        let before = success(tclig(home, &["--export"], b""));
        let mut damaged = revocation.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(!import(home, &damaged).status.success());
        assert_eq!(success(tclig(home, &["--export"], b"")), before);
        success(import(home, &revocation));
        let export = success(tclig(home, &["--export"], b""));
        assert!(
            wecanencrypt::parse_key_bytes(&export, true)
                .unwrap()
                .is_revoked
        );
        success(import(home, &revocation));
        success(import(home, &public));
        assert_eq!(success(tclig(home, &["--export"], b"")), export);
        for flag in ["-k", "-K"] {
            let listing = success(tclig(home, &[flag, &key.fingerprint], b""));
            for record in String::from_utf8(listing).unwrap().lines() {
                if !record.starts_with("fpr:") {
                    assert_eq!(record.split(':').nth(1), Some("r"), "{record}");
                }
            }
        }
    }
}

#[test]
fn failed_imports_fail_the_command_but_keep_the_other_keys() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    fs::write(home.join("valid.asc"), PUBLIC).unwrap();
    let public = success(tclig(home, &["--dearmor"], PUBLIC));
    let mut bare = Vec::new();
    PacketParser::new(public.as_slice())
        .next()
        .unwrap()
        .unwrap()
        .to_writer_with_header(&mut bare)
        .unwrap();
    for (binary, import, code) in [
        (env!("CARGO_BIN_EXE_tcli"), "import", 1),
        (env!("CARGO_BIN_EXE_tclig"), "--import", 2),
    ] {
        for data in [
            b"invalid key".as_slice(),
            b"",
            &bare,
            &PUBLIC[..PUBLIC.len() - 42],
        ] {
            let failed = run(command(home, binary).arg(import), data);
            assert_eq!(failed.status.code(), Some(code));
        }
        let partial = run(
            command(home, binary).args([import, "missing", "valid.asc"]),
            b"",
        );
        assert_eq!(partial.status.code(), Some(code));
        let listing = success(tcli(home, &["list"], b""));
        assert!(String::from_utf8_lossy(&listing).contains(PUBLIC_FP));
        success(tcli(home, &["delete", PUBLIC_FP, "-f"], b""));

        // A broken envelope must not hide valid blocks on either side.
        let other = include_bytes!("keys/hellopublic.asc");
        let stream = [PUBLIC, &PUBLIC[..PUBLIC.len() - 42], b"\n", other].concat();
        let partial = run(command(home, binary).arg(import), &stream);
        assert_eq!(partial.status.code(), Some(code));
        let exported = success(tclig(home, &["--export"], b""));
        assert_public_only(&exported, 2);
        for fp in [PUBLIC_FP, "F51C310E02DC1B7771E176D8A1C5C364EB5B9A20"] {
            success(tcli(home, &["delete", fp, "-f"], b""));
        }
    }
}

#[test]
fn import_status_distinguishes_unreadable_files_and_invalid_data() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    fs::write(home.join("valid.asc"), PUBLIC).unwrap();
    let args = ["--status-fd=1", "--import", "valid.asc", "missing", "-"];
    let partial = tclig(home, &args, b"not a key");
    assert_eq!(partial.status.code(), Some(2));
    let status = String::from_utf8(partial.stdout).unwrap();
    assert!(status.contains(&format!("IMPORT_OK 1 {PUBLIC_FP}")));
    assert_eq!(status.matches("NODATA 1").count(), 1);
    assert!(status.contains("IMPORT_RES 1 0 1 0 0 "));
    assert!(status.ends_with("[GNUPG:] FAILURE gpg-exit 33554433\n"));
}

#[cfg(unix)]
#[test]
fn file_commands_preserve_non_utf8_paths() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let dir = tempdir().unwrap();
    let home = dir.path();
    let name = OsStr::from_bytes(b"key-\xff.asc");
    fs::write(home.join(name), PUBLIC).unwrap();
    let invoke = |action| {
        run(
            command(home, env!("CARGO_BIN_EXE_tclig"))
                .arg(action)
                .arg(name),
            b"",
        )
    };
    success(invoke("--dearmor"));
    let binary = fs::read(home.join(OsStr::from_bytes(b"key-\xff.asc.gpg"))).unwrap();
    assert_public_only(&binary, 1);
    success(invoke("--import"));
    assert_public_only(&success(tclig(home, &["--export", PUBLIC_FP], b"")), 1);
    assert_eq!(invoke("--export").status.code(), Some(2));
}

#[test]
fn invalid_bindings_cannot_add_an_identity_or_change_an_existing_key() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let public = success(tclig(home, &["--dearmor"], PUBLIC));
    let mut renamed = public.clone();
    let uid = b"test user <test@gmail.com>";
    let start = renamed.windows(uid.len()).position(|s| s == uid).unwrap();
    renamed[start..start + uid.len()].copy_from_slice(b"test user <test@example.x>");
    let bad = tclig(home, &["--import"], &renamed);
    assert_eq!(bad.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("user ID self-signature"));
    assert!(success(tclig(home, &["--export"], b"")).is_empty());

    success(tclig(home, &["--import"], &public));
    let original = success(tclig(home, &["--export"], b""));
    let mut bad_subkey = public;
    *bad_subkey.last_mut().unwrap() ^= 1;
    for update in [&renamed, &bad_subkey] {
        assert_eq!(tcli(home, &["import", "-"], update).status.code(), Some(1));
        assert_eq!(success(tclig(home, &["--export"], b"")), original);
    }
}

#[test]
fn import_merge_export_and_fingerprints_are_scoped_to_homedir() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let gpg = |args: &[&str], input: &[u8]| {
        run(
            command(home, env!("CARGO_BIN_EXE_tclig"))
                .args(["--homedir", "other home"])
                .args(args),
            input,
        )
    };
    // Despite its .asc filename, the secret fixture contains binary packets.
    let armored_secret = PublicOrSecret::from_bytes_many(SECRET)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .to_armored_bytes(Default::default())
        .unwrap();
    let input = [PUBLIC, b"\n", &armored_secret].concat();
    let imported = gpg(&["--import"], &input);
    assert!(success(imported).is_empty());
    assert!(home.join("other home/keys.db").is_file());
    assert!(!home.join("test.db").exists());
    let status = success(gpg(&["--status-fd=1", "--import", "-"], PUBLIC));
    assert!(String::from_utf8_lossy(&status).contains(&format!("IMPORT_OK 0 {PUBLIC_FP}")));

    let listing = success(gpg(&["--with-colons", "--fingerprint", PUBLIC_FP], b""));
    let listing = String::from_utf8(listing).unwrap();
    let rows: Vec<_> = listing.lines().collect();
    assert!(rows[0].starts_with("pub:-:255:22:C52B42177857DD79:"));
    assert!(rows
        .iter()
        .any(|s| s.starts_with("sub:-:255:18:5A7A1560D46ED4F6:")));
    assert_eq!(rows[1], format!("fpr:::::::::{PUBLIC_FP}:"));
    assert!(rows.contains(&format!("fpr:::::::::{SUB_FP}:").as_str()));
    assert!(!listing.contains(SECRET_FP));
    let secret = success(gpg(&["-K", "--with-colons", "--fingerprint"], b""));
    assert!(String::from_utf8_lossy(&secret).contains(&format!("fpr:::::::::{SECRET_FP}:")));
    assert!(!gpg(&["--fingerprint", "absent"], b"").status.success());

    let all = success(gpg(&["--export"], b""));
    assert_public_only(&all, 2);
    let selected = success(gpg(&["--export", SUB_FP, PUBLIC_FP], b""));
    assert_public_only(&selected, 1);
    let armored = success(gpg(&["-a", "--export", SECRET_FP, "-o", "-"], b""));
    assert!(armored.starts_with(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"));
    let binary = success(tclig(home, &["--dearmor"], &armored));
    assert_public_only(&binary, 1);
    assert!(!home.join("test.db").exists());
    success(tclig(home, &["--import"], &all));
    let public = success(tclig(home, &["--with-colons", "--list-keys"], b""));
    assert!(String::from_utf8_lossy(&public).contains(SECRET_FP));
    assert!(success(tclig(home, &["--list-secret-keys"], b"")).is_empty());
}

#[test]
fn import_secret_upgrades_a_public_key_and_public_updates_keep_it_secret() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let status =
        |key| String::from_utf8(success(tclig(home, &["--import", "--status-fd=1"], key))).unwrap();
    let first = status(SECRET);
    assert!(first.contains(&format!("IMPORT_OK 17 {SECRET_FP}")));
    assert!(first.contains("IMPORT_RES 1 0 1 0 0 0 0 0 0 1 1 0 0 0 0"));
    let public = success(tclig(home, &["--export", SECRET_FP], b""));
    success(tcli(home, &["delete", SECRET_FP, "-f"], b""));
    success(tclig(home, &["--import"], &public));
    assert!(success(tclig(home, &["-K"], b"")).is_empty());
    let upgrade = status(SECRET);
    assert!(upgrade.contains(&format!("IMPORT_OK 0 {SECRET_FP}")));
    assert!(upgrade.contains(&format!("IMPORT_OK 17 {SECRET_FP}")));
    assert!(upgrade.contains("IMPORT_RES 1 0 0 0 1 0 0 0 0 1 1 0 0 0 0"));
    let duplicate = status(SECRET);
    assert!(duplicate.contains(&format!("IMPORT_OK 16 {SECRET_FP}")));
    assert!(duplicate.contains("IMPORT_RES 1 0 0 0 1 0 0 0 0 1 0 1 0 0 0"));
    success(tclig(home, &["--import"], &public));
    let listing = success(tclig(home, &["-K", SECRET_FP], b""));
    assert!(String::from_utf8_lossy(&listing).contains(SECRET_FP));
    let exported = success(tclig(home, &["--export"], b""));
    assert_public_only(&exported, 1);
}

#[test]
fn selection_human_fingerprints_and_armored_keyring_output() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let other = include_bytes!("keys/hellopublic.asc");
    let input = [PUBLIC, b"\n", other].concat();
    let imported = tclig(home, &["--quiet", "--status-fd=1", "--import"], &input);
    assert!(imported.stderr.is_empty());
    assert!(String::from_utf8_lossy(&success(imported)).contains("IMPORT_RES 2 0 2 "));

    let primary = "F4F3 88BB B194 925A E301  F844 C52B 4217 7857 DD79";
    let subkey = "102E BD23 BD5D 2D34 0FBB  DE0A DFD1 C559 2664 8D2F";
    let once = success(tclig(home, &["--fingerprint", "test@gmail.com"], b""));
    let once = String::from_utf8(once).unwrap();
    assert!(once.contains(primary));
    assert!(!once.contains(subkey));
    assert!(!once.contains("random@example.com"));
    for selector in ["<TEST@gmail.com>", "@est@gm", "=test user <test@gmail.com>"] {
        let output = success(tclig(home, &["--fingerprint", selector], b""));
        assert_eq!(output, once.as_bytes());
    }
    for selector in ["<test@gm>", "=test user", "@user"] {
        assert_eq!(
            tclig(home, &["--fingerprint", selector], b"").status.code(),
            Some(2)
        );
    }
    let pasted = tclig(home, &["--status-fd=2", "--fingerprint", primary], b"");
    let status = String::from_utf8_lossy(&pasted.stderr);
    assert!(status.contains(&format!("KEY_CONSIDERED {PUBLIC_FP} 0")));
    assert_eq!(success(pasted), once.as_bytes());
    let secret = tclig(home, &["--status-fd=2", "-K", primary], b"");
    assert_eq!(secret.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&secret.stderr).contains("ERROR keylist.getkey 17"));
    let twice = success(tclig(
        home,
        &["--fingerprint", "--fingerprint", "0x7857dd79"],
        b"",
    ));
    assert!(String::from_utf8_lossy(&twice).contains(subkey));
    let twice = success(tclig(
        home,
        &["-k", "--with-subkey-fingerprint", SUB_FP],
        b"",
    ));
    assert!(String::from_utf8_lossy(&twice).contains(subkey));

    let result = tclig(
        home,
        &["--status-fd=1", "-o", "ring.asc", "-a", "--export", "test"],
        b"",
    );
    let status = String::from_utf8(success(result)).unwrap();
    assert!(status.contains("EXPORT_RES 2 0 2"));
    let armor = fs::read(home.join("ring.asc")).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&armor)
            .matches("-----BEGIN PGP")
            .count(),
        1
    );
    assert_public_only(&success(tclig(home, &["--dearmor"], &armor)), 2);
    let none = tclig(home, &["--export", "missing"], b"");
    assert!(String::from_utf8_lossy(&none.stderr).contains("nothing exported"));
    assert!(success(none).is_empty());
    let existing = tclig(home, &["--export", "-o", "ring.asc"], b"");
    assert_eq!(existing.status.code(), Some(2));
    assert_eq!(fs::read(home.join("ring.asc")).unwrap(), armor);
    success(tclig(
        home,
        &["--yes", "--export", "-o", "ring.asc", PUBLIC_FP],
        b"",
    ));
    assert_public_only(&fs::read(home.join("ring.asc")).unwrap(), 1);
}

#[test]
fn exact_key_exports_keep_only_requested_subkeys() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    success(tclig(home, &["--import"], PUBLIC));
    let subkeys = |selectors: &[&str]| {
        let mut args = vec!["--export"];
        args.extend_from_slice(selectors);
        let data = success(tclig(home, &args, b""));
        let (mut ring, _) = PublicOrSecret::from_reader_many(&data[..]).unwrap();
        let PublicOrSecret::Public(key) = ring.next().unwrap().unwrap() else {
            panic!("expected a public key");
        };
        assert!(ring.next().is_none());
        assert_eq!(hex::encode_upper(key.fingerprint().as_bytes()), PUBLIC_FP);
        key.public_subkeys
            .iter()
            .map(|sk| hex::encode_upper(sk.fingerprint().as_bytes()))
            .collect::<Vec<_>>()
    };
    assert!(subkeys(&["0x7857dd79!"]).is_empty());
    assert_eq!(subkeys(&[&format!("{SUB_FP}!")]), [SUB_FP]);
    let all = subkeys(&[PUBLIC_FP]);
    assert_eq!(all.len(), 2);
    assert_eq!(subkeys(&["26648D2F!", "D46ED4F6!"]), all);
    assert_eq!(subkeys(&["26648D2F!", "test@gmail.com"]), all);
    assert_eq!(subkeys(&[SUB_FP]), all);
}

#[test]
fn dearmor_checks_each_block_and_does_not_clobber_files() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let binary = success(tclig(home, &["--dearmor", "-"], PUBLIC));
    assert_public_only(&binary, 1);
    assert_eq!(success(tclig(home, &["--dearmor"], &binary)), binary);
    let pair = [PUBLIC, PUBLIC].concat();
    assert_eq!(
        success(tclig(home, &["--dearmour", "-o", "-"], &pair)),
        binary.repeat(2)
    );
    fs::write(home.join("key.asc"), PUBLIC).unwrap();
    assert!(success(tclig(home, &["--dearmor", "key.asc"], b"")).is_empty());
    assert_eq!(fs::read(home.join("key.asc.gpg")).unwrap(), binary);
    let output = home.join("output");
    fs::write(&output, b"preserve").unwrap();
    let args = ["--batch", "-o", "output", "--dearmor", "key.asc"];
    assert!(!tclig(home, &args, b"").status.success());
    let mut bad_crc = PUBLIC.to_vec();
    let crc = bad_crc.windows(2).rposition(|w| w == b"\n=").unwrap();
    bad_crc[crc + 2] ^= 1;
    let truncated = &pair[..pair.len() - 42];
    for bad in [
        b"invalid".as_slice(),
        b"\xef\xbb\xbftext",
        b"\xc0\x00",
        &bad_crc,
        truncated,
    ] {
        let failed = tclig(home, &["--dearmor", "--status-fd=2"], bad);
        assert_eq!(failed.status.code(), Some(2));
        assert!(failed.stdout.is_empty());
        assert!(String::from_utf8_lossy(&failed.stderr).contains("[GNUPG:] NODATA 1"));
        assert!(!tclig(home, &["--yes", "-o", "output", "--dearmor"], bad)
            .status
            .success());
        assert_eq!(fs::read(&output).unwrap(), b"preserve");
    }
    success(tclig(home, &["--yes", "-o", "output", "--dearmor"], PUBLIC));
    assert_eq!(fs::read(output).unwrap(), binary);
    assert!(!home.join("test.db").exists());
}

#[cfg(unix)]
#[test]
fn links_cannot_redirect_keystore_or_output_writes() {
    use std::os::unix::fs::symlink;
    let dir = tempdir().unwrap();
    let home = dir.path();
    fs::create_dir(home.join("directory")).unwrap();
    symlink("directory", home.join("linked-dir")).unwrap();
    let target = home.join("preserve");
    fs::write(&target, b"preserve").unwrap();
    symlink(&target, home.join("directory/keys.db")).unwrap();
    for path in ["linked-dir", "directory"] {
        let failed = tclig(home, &["--homedir", path, "--import"], PUBLIC);
        assert_eq!(failed.status.code(), Some(2));
    }
    let args = ["--yes", "-o", "directory/keys.db", "--dearmor"];
    assert_eq!(tclig(home, &args, PUBLIC).status.code(), Some(2));
    assert!(home.join("directory/keys.db").is_symlink());
    assert_eq!(fs::read(target).unwrap(), b"preserve");
    assert!(!home.join("test.db").exists());
}

#[test]
fn keystore_flags_and_environment_have_unambiguous_precedence() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let mut cmd = command(home, env!("CARGO_BIN_EXE_tclig"));
    cmd.env_remove("TUMPA_KEYSTORE")
        .env("TUMPA_DIR", "env-dir")
        .arg("--import");
    success(run(&mut cmd, PUBLIC));
    assert!(home.join("env-dir/keys.db").is_file());
    success(tclig(
        home,
        &["--keystore", "explicit.db", "--import"],
        PUBLIC,
    ));
    assert!(home.join("explicit.db").is_file());
    assert!(!home.join("test.db").exists());
    let conflict = ["--keystore", "explicit.db", "--homedir", "other", "-k"];
    assert_eq!(tclig(home, &conflict, b"").status.code(), Some(2));
    assert!(!home.join("other").exists());
    let isolated = ["--homedir", "isolated", "-k"];
    assert!(success(tclig(home, &isolated, b"")).is_empty());
    assert!(!home.join(".tumpa").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (path, mode) in [("isolated", 0o700), ("isolated/keys.db", 0o600)] {
            let permissions = fs::metadata(home.join(path)).unwrap().permissions();
            assert_eq!(permissions.mode() & 0o777, mode);
        }
    }
}

#[cfg(unix)]
#[test]
fn homedir_signing_skips_the_default_agent() {
    use std::os::unix::net::UnixListener;
    let dir = tempdir().unwrap();
    let home = dir.path();
    fs::create_dir(home.join(".tumpa")).unwrap();
    let listener = UnixListener::bind(home.join(".tumpa/agent.sock")).unwrap();
    listener.set_nonblocking(true).unwrap();
    success(tclig(home, &["--homedir", "other", "--import"], SECRET));
    let mut sign = command(home, env!("CARGO_BIN_EXE_tclig"));
    sign.env("TUMPA_PASSPHRASE", "redhat")
        .args(["--homedir", "other", "-bau", SECRET_FP]);
    let signature = success(run(&mut sign, b"signed payload"));
    assert!(signature.starts_with(b"-----BEGIN PGP SIGNATURE-----"));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn conflicting_or_incomplete_commands_fail_before_doing_work() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    for args in [
        &["--export", "--import"][..],
        &["--fingerprint", "--encrypt", "-r", PUBLIC_FP],
        &["--dearmor", "a", "b"],
        &["--symmetric", "a", "b"],
        &["--decrypt", "a", "b"],
        &["--decrypt", "--list-only", "--verify-decrypt"],
        &["-c", "--encrypt", "-r", PUBLIC_FP],
        &["-c", "-r", PUBLIC_FP],
        &["-c", "--sign", "-u", SECRET_FP],
        &["--import", "--passphrase-file", "missing"],
        &["--import", "--status-fd", "2147483647"],
        &["-c", "--batch"],
        &["-c", "--pinentry-mode", "loopback"],
        &["-c", "--passphrase-fd", "2147483647"],
        &["-c", "--passphrase", ""],
        &["-c", "--passphrase-file", "missing", "--passphrase-fd", "0"],
        &["--decrypt", "--batch"],
    ] {
        let output = tclig(home, args, b"invalid");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
    for args in [
        &["--batch", "-d", "--status-fd=1"][..],
        &["--batch", "-d", "--list-only", "--status-fd=1"],
    ] {
        let failed = tclig(home, args, b"not encrypted");
        assert_eq!(failed.status.code(), Some(2));
        assert_eq!(failed.stdout, b"[GNUPG:] NODATA 1\n");
    }
    assert!(fs::read_dir(home).unwrap().next().is_none());
}

#[cfg(unix)]
#[test]
fn interactive_encryption_requires_confirmation_and_batch_never_prompts() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let home = dir.path();
    let pinentry = home.join("mock-pinentry");
    fs::write(
        &pinentry,
        r#"#!/bin/sh
echo OK
answer=first
while IFS= read -r line; do
    case "$line" in
        'SETPROMPT Repeat passphrase') answer=second ;;
        GETPIN)
            echo "$answer" >> prompts
            if [ "$CANCEL" = yes ]; then
                echo 'ERR 83886179 Operation cancelled'
                continue
            fi
            echo "D $answer"
            ;;
        BYE) exit 0 ;;
    esac
    echo OK
done
"#,
    )
    .unwrap();
    fs::set_permissions(&pinentry, fs::Permissions::from_mode(0o700)).unwrap();
    let mut cmd = command(home, env!("CARGO_BIN_EXE_tclig"));
    cmd.env("PINENTRY_PROGRAM", pinentry)
        .env_remove("CANCEL")
        .args(["-c", "-o", "result"]);
    let mismatch = run(&mut cmd, b"plaintext");
    assert_eq!(mismatch.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("Passphrases do not match"));
    assert!(mismatch.stdout.is_empty());
    assert!(!home.join("result").exists());
    let cancel = run(cmd.env("CANCEL", "yes"), b"plaintext");
    assert_eq!(cancel.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&cancel.stderr).contains("cancelled by user"));
    assert!(cancel.stdout.is_empty());
    assert!(!home.join("result").exists());
    assert_eq!(run(cmd.arg("--batch"), b"plaintext").status.code(), Some(2));
    assert_eq!(
        fs::read(home.join("prompts")).unwrap(),
        b"first\nsecond\nfirst\n"
    );
    assert_eq!(
        fs::read_dir(home).unwrap().count(),
        2,
        "leftover staged output"
    );
}

#[test]
fn invalid_passphrase_lines_never_create_output() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let args = ["-c", "--batch", "--passphrase-file", "pw", "-o", "result"];
    for (line, expected) in [
        (b"\n".to_vec(), "Empty symmetric passphrase"),
        (b"secret\0ignored\n".to_vec(), "NUL in passphrase"),
        (vec![b'x'; 65_537], "Passphrase line too long"),
    ] {
        fs::write(home.join("pw"), line).unwrap();
        let failed = tclig(home, &args, b"plaintext");
        assert_eq!(failed.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&failed.stderr).contains(expected));
        assert!(failed.stdout.is_empty());
        assert!(!home.join("result").exists());
    }
}

#[test]
fn symmetric_status_distinguishes_wrapping_and_payload_ciphers() {
    use pgp::composed::MessageBuilder;
    use pgp::crypto::{hash::HashAlgorithm, sym::SymmetricKeyAlgorithm};
    use pgp::packet::{PacketHeader, SymKeyEncryptedSessionKey};
    use pgp::ser::Serialize;
    use pgp::types::{StringToKey, Tag};

    // MessageBuilder normally uses the same cipher for both layers. Build
    // the v4 SKESK separately so it wraps an AES-256 session key with AES-128.
    let mut rng = rand::rng();
    let wrapping = SymmetricKeyAlgorithm::AES128;
    let payload = SymmetricKeyAlgorithm::AES256;
    let message = MessageBuilder::from_bytes("", "different ciphers").seipd_v1(&mut rng, payload);
    let s2k = StringToKey::new_iterated(&mut rng, HashAlgorithm::Sha256, 96);
    let key = s2k.derive_key(b"example", wrapping.key_size()).unwrap();
    let mut wrapped = vec![u8::from(payload)];
    wrapped.extend_from_slice(message.session_key().as_ref());
    wrapping
        .encrypt_with_iv_regular(key.as_ref(), &[0; 16], &mut wrapped)
        .unwrap();
    let len = 2 + s2k.write_len() + wrapped.len();
    let skesk = SymKeyEncryptedSessionKey::V4 {
        packet_header: PacketHeader::new_fixed(Tag::SymKeyEncryptedSessionKey, len as u32),
        sym_algorithm: wrapping,
        s2k,
        encrypted_key: wrapped.into(),
    };
    let mut ciphertext = Vec::new();
    skesk.to_writer_with_header(&mut ciphertext).unwrap();
    message.to_writer(&mut rng, &mut ciphertext).unwrap();

    let dir = tempdir().unwrap();
    let output = tclig(
        dir.path(),
        &["--batch", "--passphrase", "example", "--status-fd=2", "-d"],
        &ciphertext,
    );
    let status = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{status}");
    assert_eq!(output.stdout, b"different ciphers");
    assert!(status.contains("NEED_PASSPHRASE_SYM 7 3 8"), "{status}");
    assert!(status.contains("DECRYPTION_INFO 2 9 0"), "{status}");
}

#[test]
fn symmetric_passphrase_and_payload_can_share_stdin() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let payload = b"some bytes\x00\xff\n";
    let input = [b" a passphrase\xff \n".as_slice(), payload].concat();
    let ciphertext = success(tclig(
        home,
        &[
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase-fd",
            "0",
            "-ac",
        ],
        &input,
    ));
    assert!(ciphertext.starts_with(b"-----BEGIN PGP MESSAGE-----"));
    fs::write(home.join("message.asc"), &ciphertext).unwrap();
    fs::write(home.join("pw"), b" a passphrase\xff \nignored\n").unwrap();
    let decrypted = tclig(
        home,
        &[
            "--batch",
            "--passphrase-file",
            "pw",
            "--decrypt",
            "--verify-decrypt",
            "-o",
            "out",
            "message.asc",
        ],
        b"",
    );
    let status = String::from_utf8_lossy(&decrypted.stderr);
    assert!(status.contains("NEED_PASSPHRASE_SYM 9 3 10"));
    assert!(status.contains("DECRYPTION_INFO 2 9 0"));
    assert!(status.contains("PLAINTEXT 62 "));
    assert!(status.contains(&format!("PLAINTEXT_LENGTH {}", payload.len())));
    assert!(status.contains("DECRYPTION_OKAY"));
    assert!(status.contains("GOODMDC"));
    assert!(status.contains("END_DECRYPTION"));
    assert!(success(decrypted).is_empty());
    assert_eq!(fs::read(home.join("out")).unwrap(), payload);
    let list = tclig(home, &["--batch", "-d", "--list-only", "message.asc"], b"");
    assert!(String::from_utf8_lossy(&list.stderr).contains("passphrase"));
    assert!(success(list).is_empty());
    let list = tclig(
        home,
        &["--batch", "-d", "--list-only", "--status-fd=1"],
        &ciphertext,
    );
    assert_eq!(
        success(list),
        b"[GNUPG:] BEGIN_DECRYPTION\n[GNUPG:] END_DECRYPTION\n"
    );
    let batch = tclig(home, &["--batch", "--status-fd=2", "-d"], &ciphertext);
    assert_eq!(batch.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&batch.stderr).contains("MISSING_PASSPHRASE"));
    assert!(batch.stdout.is_empty());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(home.join("out")).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(!home.join("test.db").exists());
}

#[test]
fn symmetric_failure_never_publishes_plaintext() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    fs::write(home.join("input"), b"keep secret").unwrap();
    let mut cmd = command(home, env!("CARGO_BIN_EXE_tclig"));
    cmd.env("TUMPA_PASSPHRASE", "passphrase")
        .args(["--symmetric", "input"]);
    assert!(success(run(&mut cmd, b"")).is_empty());
    let mut binary = fs::read(home.join("input.gpg")).unwrap();
    assert_eq!(run(&mut cmd, b"").status.code(), Some(2));
    assert_eq!(fs::read(home.join("input.gpg")).unwrap(), binary);
    let failed = tclig(
        home,
        &["--batch", "--passphrase", "wrong", "--status-fd=2", "-d"],
        &binary,
    );
    assert_eq!(failed.status.code(), Some(2));
    assert!(failed.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&failed.stderr).contains("DECRYPTION_INFO"));
    *binary.last_mut().unwrap() ^= 1;
    let failed = tclig(
        home,
        &[
            "--status-fd=2",
            "--yes",
            "--passphrase",
            "passphrase",
            "-d",
            "-o",
            "input",
        ],
        &binary,
    );
    assert!(!failed.status.success());
    assert!(failed.stdout.is_empty());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("DECRYPTION_FAILED"));
    assert_eq!(fs::read(home.join("input")).unwrap(), b"keep secret");
    assert!(!home.join("test.db").exists());
}
