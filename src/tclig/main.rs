mod cli;
mod streams;

use std::io::{stderr, stdin, stdout, Read};

use anyhow::Context;
use clap::{CommandFactory, Parser};
use clap_complete::generate;
use tumpa_cli::{gpg, pinentry, text};

use cli::*;

fn main() {
    env_logger::builder().format_timestamp_micros().init();

    let args = Args::parse();
    let verifying = args.verify.is_some();
    if let Err(e) = run(args) {
        if verifying && matches!(e.downcast_ref(), Some(libtumpa::Error::KeyNotFound(_))) {
            std::process::exit(2);
        }
        eprintln!("gpg: {}", text::error_message(&format!("{e:#}"), "  "));
        std::process::exit(if verifying { 1 } else { 2 });
    }
}

fn run(args: Args) -> anyhow::Result<()> {
    let keystore_path = if let Some(dir) = &args.homedir {
        pinentry::disable_agent();
        Some(dir.join("keys.db"))
    } else {
        // libtumpa resolves TUMPA_KEYSTORE, then TUMPA_DIR, when the
        // command line did not explicitly choose either path.
        args.keystore.clone()
    };
    let (quiet, overwrite, status_fd) = (args.quiet, args.yes, args.status_fd);
    let batch = args.batch || args.pinentry_mode.is_some();
    let options = |p: streams::PassphraseArgs| -> anyhow::Result<_> {
        Ok(gpg::symmetric::Options {
            passphrase: p.read()?,
            batch,
            overwrite,
        })
    };

    match Mode::try_from(args).map_err(anyhow::Error::msg)? {
        Mode::Sign {
            signer_id,
            armor,
            digest_algo,
            shape,
        } => match shape {
            SignShape::Detached => gpg::sign::sign(
                stdin(),
                stdout(),
                stderr(),
                &signer_id,
                armor,
                digest_algo.as_deref(),
                keystore_path.as_ref(),
            ),
            SignShape::Cleartext => gpg::sign::clearsign(
                stdin(),
                stdout(),
                stderr(),
                &signer_id,
                keystore_path.as_ref(),
            ),
            SignShape::InlineOpaque => gpg::sign::sign_inline(
                stdin(),
                stdout(),
                stderr(),
                &signer_id,
                keystore_path.as_ref(),
            ),
        },
        Mode::Verify {
            signature_file,
            input,
        } => {
            let data: Box<dyn Read> =
                if let Some(path) = input {
                    Box::new(std::fs::File::open(&path).with_context(|| {
                        format!("Failed to open signed data {}", path.display())
                    })?)
                } else {
                    Box::new(stdin())
                };
            gpg::verify::verify(
                data,
                stdout(),
                stderr(),
                &signature_file,
                keystore_path.as_ref(),
            )
        }
        Mode::Encrypt {
            recipients,
            output,
            input,
            armor,
            signer_id,
        } => match status_fd {
            Some(fd) => gpg::encrypt::encrypt_with_status(
                input.as_ref(),
                &output,
                &recipients,
                armor,
                signer_id.as_deref(),
                keystore_path.as_ref(),
                streams::status(Some(fd))?,
            ),
            None => gpg::encrypt::encrypt(
                input.as_ref(),
                &output,
                &recipients,
                armor,
                signer_id.as_deref(),
                keystore_path.as_ref(),
            ),
        },
        Mode::Symmetric {
            input,
            output,
            armor,
            passphrase,
        } => gpg::symmetric::encrypt(
            &input,
            output.as_deref(),
            armor,
            options(passphrase)?,
            streams::status(status_fd)?,
        ),
        Mode::Decrypt {
            input,
            output,
            verify,
            passphrase,
        } => gpg::decrypt::decrypt_with_options(
            &input,
            output.as_ref(),
            keystore_path.as_ref(),
            verify,
            options(passphrase)?,
            streams::status(status_fd.or(verify.then_some(2)))?,
        ),
        Mode::DecryptListOnly { input } => {
            gpg::decrypt::list_recipients(&input, streams::status(status_fd)?)
        }
        Mode::Import { paths } => gpg::keys::import(
            &paths,
            keystore_path.as_ref(),
            quiet,
            streams::status(status_fd)?,
        ),
        Mode::ShowKeys { paths, listing } => {
            gpg::keys::show_keys(&paths, listing, streams::status(status_fd)?)
        }
        Mode::Export {
            key_ids,
            output,
            armor,
        } => gpg::keys::export(
            &key_ids,
            keystore_path.as_ref(),
            armor,
            &output,
            overwrite,
            quiet,
            streams::status(status_fd)?,
        ),
        Mode::Dearmor { input, output } => gpg::armor::dearmor(
            &input,
            output.as_deref(),
            overwrite,
            streams::status(status_fd)?,
        ),
        Mode::ListKeys {
            key_ids,
            secret,
            fingerprints,
            with_colons,
        } => gpg::keys::list_keys(
            &key_ids,
            secret,
            fingerprints,
            with_colons,
            keystore_path.as_ref(),
            streams::status(status_fd)?,
        ),
        Mode::ListConfig => gpg::keys::list_config(),
        Mode::Completions { shell } => {
            generate(shell, &mut Args::command(), "tclig", &mut stdout());
            Ok(())
        }
        Mode::None => {
            print_help();
            Ok(())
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
        .unwrap_or_else(|| "tclig".to_string());

    eprintln!(
        "tclig - GPG drop-in backed by the tumpa keystore

Invoked by git, pass, and anything else that expects a `gpg.program`.
For human-facing key management use `tcli` instead.

To use with git:

  $ git config --global gpg.program {exe}
  $ git config --global user.signingkey <FINGERPRINT>
  $ git config --global commit.gpgsign true

To use with pass (password-store):

  $ ln -s {exe} ~/bin/gpg2
  $ pass init <FINGERPRINT>

Keys are stored in ~/.tumpa/keys.db by default. Use --homedir DIR
for an isolated DIR/keys.db. Hardware OpenPGP cards are tried before
software keys. See --help for key import, public export, fingerprints,
dearmoring and passphrase encryption."
    );
}
