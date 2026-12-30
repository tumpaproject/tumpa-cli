//! SSH agent listeners and identity providers.
//!
//! [`run_agent`] serves OpenPGP and on-disk SSH keys. [`run_agent_with_piv`]
//! additionally accepts local [`piv::Selection`]s. The combined agent uses
//! [`crate::agent::run_agent_with_piv`] to share its credential cache and
//! check both socket paths before it starts accepting clients.

pub mod agent;
mod cards;
pub mod disk_keys;
pub mod piv;

/// SSH agent protocol signature flags (draft-miller-ssh-agent 5.3):
/// the RSA hash algorithm the client asked for. Shared by the card
/// sign path (`agent::prepare_sign_data`) and the disk key sign path
/// (`disk_keys::sign`) so the two can never diverge.
pub const SSH_AGENT_RSA_SHA2_256: u32 = 2;
pub const SSH_AGENT_RSA_SHA2_512: u32 = 4;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::Result;
#[cfg(unix)]
use ssh_agent_lib::agent::service_binding::{Binding, Listener};

use crate::cache::CredentialCache;
use agent::TumpaBackend;

/// SSH comment for an OpenPGP key: its first user ID, or the fingerprint.
///
/// Control characters are removed. A line break in the comment could add
/// another key to an `authorized_keys` file, so wecanencrypt rejects them.
pub fn key_comment(key_info: &wecanencrypt::KeyInfo) -> String {
    key_info
        .user_ids
        .first()
        .map(|u| libtumpa::verify::sanitize_uid_for_status(&u.value))
        .unwrap_or_else(|| key_info.fingerprint.clone())
}

/// Runs the SSH agent with PIV disabled.
///
/// # Errors
///
/// Returns an error if the requested endpoint cannot be bound or served.
pub async fn run_agent(host: &str, keystore_path: Option<PathBuf>) -> Result<()> {
    run_agent_with_piv(host, keystore_path, Vec::new()).await
}

/// Runs a Unix SSH agent with a caller-provided credential cache.
///
/// The caller controls cache expiry. This entry point leaves PIV disabled.
///
/// # Errors
///
/// Returns an error if the requested endpoint cannot be bound or served.
#[cfg(unix)]
pub async fn run_agent_with_cache(
    host: &str,
    keystore_path: Option<PathBuf>,
    cache: Arc<Mutex<CredentialCache>>,
) -> Result<()> {
    let listener = bind_listener(host, &[], None)?;
    serve(listener, TumpaBackend::with_cache(keystore_path, cache)).await
}

/// Runs the standalone agent with explicitly selected PIV keys.
///
/// On Unix, a nonempty selection requires a `unix://` binding. The agent
/// reserves every selected fingerprint even when its token is absent.
/// Local OpenPGP and disk keys with that fingerprint stay hidden.
///
/// # Errors
///
/// Returns an error for incompatible PIV bindings or listener failures.
pub async fn run_agent_with_piv(
    host: &str,
    keystore_path: Option<PathBuf>,
    piv_keys: Vec<piv::Selection>,
) -> Result<()> {
    #[cfg(unix)]
    let listener = bind_listener(host, &piv_keys, None)?;
    #[cfg(windows)]
    let listener = crate::agent::windows::PipeListener::bind(std::path::Path::new(host))?;
    let cache = Arc::new(Mutex::new(CredentialCache::new()));
    serve(
        listener,
        TumpaBackend::with_cache_and_piv(keystore_path, cache, piv_keys),
    )
    .await
}

/// Binds the SSH endpoint before the combined agent starts its accept loop.
///
/// The combined agent passes its already bound credential socket. Compare
/// filesystem identities before handing the path to the binding library,
/// which removes any existing Unix socket. Standalone callers pass `None`.
///
/// # Errors
///
/// Rejects invalid transports, credential socket aliases and non-socket
/// destinations. Propagates metadata and bind failures.
#[cfg(unix)]
pub(crate) fn bind_listener(
    host: &str,
    piv_keys: &[piv::Selection],
    credential_socket: Option<&std::path::Path>,
) -> Result<Listener> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    anyhow::ensure!(
        piv_keys.is_empty() || host.starts_with("unix://"),
        "PIV requires a local Unix SSH socket"
    );
    let binding: Binding = host
        .parse()
        .map_err(|e| anyhow::anyhow!("Invalid binding '{}': {}", host, e))?;

    if host.starts_with("tcp://") {
        eprintln!(
            "WARNING: Binding SSH agent to a TCP socket exposes it to the network.\n\
             The SSH agent protocol has no authentication -- any host that can\n\
             connect will be able to request signatures. Use unix:// instead."
        );
    }

    let listener = if let Binding::FilePath(path) = &binding {
        // service-binding unlinks an existing path before binding.
        match path.symlink_metadata() {
            Ok(meta) => {
                anyhow::ensure!(
                    meta.file_type().is_socket(),
                    "Refusing to replace non-socket {}",
                    path.display()
                );
                // Relative paths and symlinked parents can name the same socket.
                if let Some(credential_socket) = credential_socket {
                    let credential = credential_socket.metadata()?;
                    anyhow::ensure!(
                        (meta.dev(), meta.ino()) != (credential.dev(), credential.ino()),
                        "SSH and credential sockets must be separate"
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        // SAFETY: umask takes a mode by value. Restore the process-wide
        // mask before yielding to the runtime, including on bind failure.
        let old = unsafe { libc::umask(0o177) };
        let result = Listener::try_from(binding);
        // SAFETY: restore the mode returned by the preceding umask call.
        unsafe { libc::umask(old) };
        result?
    } else {
        binding.try_into()?
    };
    if let Some(socket_path) = host.strip_prefix("unix://") {
        eprintln!("SSH_AUTH_SOCK={}; export SSH_AUTH_SOCK;", socket_path);
    }
    log::info!("SSH agent listening on {}", host);
    Ok(listener)
}

#[cfg(unix)]
pub(crate) async fn serve(listener: Listener, backend: TumpaBackend) -> Result<()> {
    ssh_agent_lib::agent::bind(listener, backend).await?;
    Ok(())
}

#[cfg(windows)]
pub(crate) async fn serve(
    listener: crate::agent::windows::PipeListener,
    backend: TumpaBackend,
) -> Result<()> {
    ssh_agent_lib::agent::listen(listener, backend).await?;
    Ok(())
}
