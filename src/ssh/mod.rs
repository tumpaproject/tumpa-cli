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

use anyhow::Result;
#[cfg(unix)]
use ssh_agent_lib::agent::service_binding::{Binding, Listener};

use agent::TumpaBackend;

/// Run the SSH agent, listening on the given binding.
#[cfg(unix)]
pub async fn run_agent(
    host: &str,
    keystore_path: Option<PathBuf>,
    piv_keys: Vec<piv::Selection>,
) -> Result<()> {
    let listener = bind_listener(host, &piv_keys)?;
    serve(listener, TumpaBackend::new(keystore_path, piv_keys)).await
}

#[cfg(unix)]
pub(crate) fn bind_listener(host: &str, piv_keys: &[piv::Selection]) -> Result<Listener> {
    use std::os::unix::fs::FileTypeExt;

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
            Ok(meta) => anyhow::ensure!(
                meta.file_type().is_socket(),
                "Refusing to replace non-socket {}",
                path.display()
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        // SAFETY: umask takes a mode by value. Restore the process-wide
        // mask before yielding to the runtime, including on bind failure.
        let old = unsafe { libc::umask(0o177) };
        let result = Listener::try_from(binding);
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
pub async fn run_agent(
    host: &str,
    keystore_path: Option<PathBuf>,
    piv_keys: Vec<piv::Selection>,
) -> Result<()> {
    let listener = crate::agent::windows::PipeListener::bind(std::path::Path::new(host))?;
    serve(listener, TumpaBackend::new(keystore_path, piv_keys)).await
}

#[cfg(windows)]
pub(crate) async fn serve(
    listener: crate::agent::windows::PipeListener,
    backend: TumpaBackend,
) -> Result<()> {
    ssh_agent_lib::agent::listen(listener, backend).await?;
    Ok(())
}
