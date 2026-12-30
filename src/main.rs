mod cli;

#[cfg(feature = "experimental")]
mod upload_card {
    pub use tumpa_cli::upload_card::*;
}

use std::io::stdout;

use clap::{CommandFactory, Parser};
use clap_complete::generate;
use libtumpa::verify::sanitize_uid_for_status;
use tumpa_cli::{
    cache_cmd, card_link, decrypt_cmd, encrypt_cmd, keystore, pinentry, sign_cmd, ssh, store,
    verify_cmd,
};

use cli::*;

fn main() {
    env_logger::builder().format_timestamp_micros().init();

    let args = Args::parse();
    let keystore_path = args.keystore.clone();

    let mut verify_exit_code: Option<i32> = None;

    let res = match Mode::try_from(args) {
        Ok(Mode::ListKeys) => list_keys(keystore_path.as_ref()),
        Ok(Mode::Agent {
            ssh,
            ssh_host,
            cache_ttl,
            piv_keys,
        }) => {
            let rt = tokio::runtime::Runtime::new().expect("Failed to create tokio runtime");
            rt.block_on(tumpa_cli::agent::run_agent_with_piv(
                ssh,
                ssh_host,
                cache_ttl,
                keystore_path,
                piv_keys,
            ))
        }
        Ok(Mode::SshAgent { host, piv_keys }) => {
            let rt = tokio::runtime::Runtime::new().expect("Failed to create tokio runtime");
            rt.block_on(ssh::run_agent_with_piv(&host, keystore_path, piv_keys))
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Ok(Mode::Piv(cmd)) => match cmd {
            PivCommand::Status { slot } => ssh::piv::status(slot),
            PivCommand::SshExport { slot, fingerprint } => ssh::piv::export(slot, fingerprint),
        },
        Ok(Mode::SshExport {
            key_id,
            ssh_pubkey_file,
        }) => ssh_export(&key_id, &ssh_pubkey_file, keystore_path.as_ref()),
        Ok(Mode::Import { paths, recursive }) => {
            keystore::cmd_import(&paths, recursive, keystore_path.as_ref())
        }
        Ok(Mode::Export {
            key_id,
            binary,
            output,
        }) => keystore::cmd_export(&key_id, binary, output.as_ref(), keystore_path.as_ref()),
        Ok(Mode::Info { key_id }) => keystore::cmd_info(&key_id, keystore_path.as_ref()),
        Ok(Mode::Desc { path }) => keystore::cmd_desc(&path),
        Ok(Mode::Delete { key_id, force }) => {
            keystore::cmd_delete(&key_id, force, keystore_path.as_ref())
        }
        Ok(Mode::Search { query, email }) => {
            keystore::cmd_search(&query, email, keystore_path.as_ref())
        }
        Ok(Mode::Fetch { email, dry_run }) => {
            keystore::cmd_fetch(&email, dry_run, keystore_path.as_ref())
        }
        Ok(Mode::Completions { shell }) => {
            generate(shell, &mut Args::command(), "tcli", &mut stdout());
            Ok(())
        }
        Ok(Mode::CardStatus) => card_status(),
        #[cfg(feature = "experimental")]
        Ok(Mode::UploadToCard {
            key_id,
            which,
            card_ident,
            include_signing,
            include_encryption,
            include_authentication,
        }) => upload_card::cmd_upload_to_card(
            &key_id,
            which,
            keystore_path.as_ref(),
            card_ident.as_deref(),
            include_signing,
            include_encryption,
            include_authentication,
        ),
        #[cfg(feature = "experimental")]
        Ok(Mode::ResetCard { card_ident }) => upload_card::cmd_reset_card(card_ident.as_deref()),
        Ok(Mode::ListCards) => tumpa_cli::list_cards::cmd_list_cards(),
        Ok(Mode::CardLink {
            dry_run,
            card_ident,
        }) => card_link::cmd_card_link(dry_run, card_ident.as_deref(), keystore_path.as_ref()),
        Ok(Mode::ShowSocket { ssh }) => {
            if ssh {
                match tumpa_cli::agent::default_ssh_socket_path() {
                    Ok(path) => {
                        println!("{}", path);
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            } else {
                match tumpa_cli::agent::default_socket_path() {
                    Ok(path) => {
                        println!("{}", path.display());
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
        }
        Ok(Mode::Sign {
            input,
            with_key,
            binary,
            output,
        }) => sign_cmd::cmd_sign(
            &input,
            &with_key,
            binary,
            output.as_ref(),
            keystore_path.as_ref(),
        ),
        Ok(Mode::SignInline {
            input,
            with_key,
            output,
        }) => sign_cmd::cmd_sign_inline(&input, &with_key, output.as_ref(), keystore_path.as_ref()),
        Ok(Mode::Encrypt {
            input,
            recipients,
            sign_with,
            binary,
            output,
        }) => encrypt_cmd::cmd_encrypt(
            &input,
            &recipients,
            sign_with.as_deref(),
            binary,
            output.as_ref(),
            keystore_path.as_ref(),
        ),
        Ok(Mode::Decrypt { input, output }) => {
            decrypt_cmd::cmd_decrypt(&input, output.as_ref(), keystore_path.as_ref())
        }
        Ok(Mode::CacheClear { target }) => cache_cmd::cmd_cache_clear(target.as_deref()),
        Ok(Mode::Verify {
            input,
            signature,
            with_key_file,
        }) => match verify_cmd::cmd_verify(
            &input,
            signature.as_ref(),
            with_key_file.as_ref(),
            keystore_path.as_ref(),
        ) {
            Ok(exit) => {
                verify_exit_code = Some(exit.code());
                Ok(())
            }
            Err(e) => Err(e),
        },
        Ok(Mode::None) => {
            print_help();
            Ok(())
        }
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
    };

    if let Err(e) = res {
        eprintln!(
            "Error: {}",
            tumpa_cli::text::error_message(&format!("{e:#}"), "  ")
        );
        std::process::exit(1);
    }

    if let Some(code) = verify_exit_code {
        if code != 0 {
            std::process::exit(code);
        }
    }
}

#[cfg(windows)]
fn print_help() {
    Args::command().print_help().expect("failed to print help");
    println!();
}

#[cfg(unix)]
fn print_help() {
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(String::from))
        .unwrap_or_else(|| "tcli".to_string());

    eprintln!(
        "tcli - key management and SSH agent backed by tumpa keystore

For git signing and pass integration, use `tclig` as the GPG drop-in:

    $ git config --global gpg.program tclig
    $ ln -sf $(which tclig) ~/bin/gpg2

To list keys in the keystore:

    $ {exe} list

Keys are stored in ~/.tumpa/keys.db (managed by the tumpa desktop app).
Hardware OpenPGP cards are tried first, then software keys from the keystore.

Run `{exe} --help` for the full subcommand list."
    );
}

fn ssh_export(
    key_id: &str,
    ssh_pubkey_file: &std::path::PathBuf,
    keystore_path: Option<&std::path::PathBuf>,
) -> anyhow::Result<()> {
    let keystore = store::open_keystore(keystore_path)?;
    let (cert_data, cert_info) = store::resolve_signer(&keystore, key_id)?;

    let comment = tumpa_cli::ssh::key_comment(&cert_info);
    let ssh_pubkey = wecanencrypt::get_ssh_pubkey(&cert_data, Some(&comment))
        .map_err(|e| anyhow::anyhow!("Failed to export SSH public key: {}", e))?;
    std::fs::write(ssh_pubkey_file, &ssh_pubkey)
        .map_err(|e| anyhow::anyhow!("Failed to write {:?}: {}", ssh_pubkey_file, e))?;

    eprintln!("Exported SSH public key to {:?}", ssh_pubkey_file);

    Ok(())
}

fn list_keys(keystore_path: Option<&std::path::PathBuf>) -> anyhow::Result<()> {
    let keystore = store::open_keystore(keystore_path)?;
    let keys = keystore.list_keys()?;

    if keys.is_empty() {
        println!("No keys in keystore.");
        return Ok(());
    }

    for key in &keys {
        let secret_marker = if key.is_secret { "sec" } else { "pub" };
        let uid = key
            .user_ids
            .first()
            .map(|u| sanitize_uid_for_status(&u.value))
            .unwrap_or_else(|| "<no UID>".to_string());

        println!("{} {} {}", secret_marker, key.fingerprint, uid);
    }

    Ok(())
}

fn card_status() -> anyhow::Result<()> {
    let cards = tumpa_cli::list_cards::connected_cards()?;

    if cards.is_empty() {
        println!("No OpenPGP card detected.");
        return Ok(());
    }

    for (i, card_summary) in cards.iter().enumerate() {
        if i > 0 {
            println!();
        }

        let info = wecanencrypt::card::get_card_details(Some(&card_summary.ident))
            .map_err(|e| anyhow::anyhow!("Failed to read card {}: {}", card_summary.ident, e))?;

        println!(
            "Manufacturer .....: {}",
            info.manufacturer_name.as_deref().unwrap_or("Unknown")
        );
        println!("Serial number ....: {}", info.serial_number);

        if let Some(ref name) = info.cardholder_name {
            let formatted = pinentry::format_cardholder_name(name);
            if !formatted.is_empty() {
                println!("Name of cardholder: {}", formatted);
            }
        }

        if let Some(ref url) = info.public_key_url {
            if !url.is_empty() {
                println!("URL of public key : {}", sanitize_uid_for_status(url));
            }
        }

        print_card_key("Signature key ....", &info.signature_fingerprint);
        print_card_key("Encryption key ...", &info.encryption_fingerprint);
        print_card_key("Authentication key", &info.authentication_fingerprint);

        println!("Signature counter : {}", info.signature_counter);
        println!(
            "PIN retry counter : {} {} {}",
            info.pin_retry_counter, info.reset_code_retry_counter, info.admin_pin_retry_counter
        );
    }

    Ok(())
}

fn print_card_key(label: &str, fingerprint: &Option<String>) {
    match fingerprint {
        Some(fp) if !fp.is_empty() && fp != "0000000000000000000000000000000000000000" => {
            // Format as "XXXX XXXX XXXX XXXX XXXX  XXXX XXXX XXXX XXXX XXXX"
            // (groups of 4, double space after the 5th group, matching gpg)
            let fp_upper = fp.to_uppercase();
            let groups: Vec<&str> = (0..fp_upper.len())
                .step_by(4)
                .map(|i| &fp_upper[i..(i + 4).min(fp_upper.len())])
                .collect();
            let formatted = if groups.len() >= 10 {
                format!("{}  {}", groups[..5].join(" "), groups[5..].join(" "))
            } else {
                groups.join(" ")
            };
            println!("{}: {}", label, formatted);
        }
        _ => {
            println!("{}: [none]", label);
        }
    }
}
