pub mod pinentry;
pub mod protocol;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::Result;
#[cfg(windows)]
use ssh_agent_lib::agent::ListeningSocket;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::cache::CredentialCache;
use pinentry::{is_desktop_session, PromptDeduper, SharedOutcome};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::{default_socket_path, default_ssh_socket_path};
#[cfg(windows)]
pub(crate) mod windows;
#[cfg(windows)]
pub use windows::{default_socket_path, default_ssh_socket_path};

mod client;
pub(crate) use client::request;

/// Run the unified agent.
///
/// Starts the GPG passphrase cache on its platform-specific local endpoint.
/// If `ssh` is true, also starts the SSH agent.
///
/// # Security model
///
/// Windows uses local named pipes restricted to the current user SID. On Unix
/// the agent socket is created with 0600 permissions (owner-only).
/// Any process running as the same UID can connect and read cached
/// passphrases. This is the same trust model as gpg-agent and
/// ssh-agent — security relies on Unix file permissions, not on
/// protocol-level authentication. Passphrases are transmitted in
/// base64 encoding (not encrypted) over the socket.
///
/// # Errors
///
/// Returns an error if either requested endpoint cannot be created or bound.
pub async fn run_agent(
    ssh: bool,
    ssh_host: Option<String>,
    cache_ttl: u64,
    keystore_path: Option<PathBuf>,
) -> Result<()> {
    run_agent_with_piv(ssh, ssh_host, cache_ttl, keystore_path, Vec::new()).await
}

/// Runs the unified agent with explicitly selected PIV keys.
///
/// The credential listener is bound first so Unix can compare its device
/// and inode with any existing SSH socket. A failed SSH bind stops startup.
/// The cache sweep uses `cache_ttl` in seconds. PIV verification lives on
/// the token and is independent of the credential cache.
///
/// # Errors
///
/// Returns an error for PIV without SSH, incompatible endpoints, or failure
/// to create or bind either listener.
pub async fn run_agent_with_piv(
    ssh: bool,
    ssh_host: Option<String>,
    cache_ttl: u64,
    keystore_path: Option<PathBuf>,
    piv_keys: Vec<crate::ssh::piv::Selection>,
) -> Result<()> {
    anyhow::ensure!(ssh || piv_keys.is_empty(), "PIV keys require agent --ssh");
    let cache = Arc::new(Mutex::new(CredentialCache::new()));
    let socket_path = default_socket_path()?;

    #[cfg(unix)]
    let listener = unix::listen(&socket_path)?;
    #[cfg(windows)]
    let mut listener = windows::PipeListener::bind(&socket_path)?;

    eprintln!("Agent listening on {:?}", socket_path);
    eprintln!("Cache TTL: {} seconds", cache_ttl);

    // Probe pinentry availability and headless state at startup.
    // Logging only — per-request behaviour is decided in handle_client.
    match crate::pinentry::resolve_pinentry() {
        Some((name, path)) => eprintln!("Pinentry: {} at {}", name, path.display()),
        None => eprintln!(
            "Pinentry: not found (tried: {})",
            crate::pinentry::pinentry_candidates().join(", ")
        ),
    }
    if !is_desktop_session() {
        eprintln!("Pinentry: headless session — agent will return PINENTRY_UNAVAILABLE");
    }

    let deduper = Arc::new(PromptDeduper::new());

    // Start background cache sweep task
    let sweep_cache = cache.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            if let Ok(mut c) = sweep_cache.lock() {
                let removed = c.sweep(cache_ttl);
                if removed > 0 {
                    log::info!("Cache sweep: removed {} expired entries", removed);
                }
            }
        }
    });

    // Start SSH agent if requested
    if ssh {
        #[cfg(unix)]
        let ssh_listener = {
            let host = match ssh_host {
                Some(host) => host,
                None => format!("unix://{}", default_ssh_socket_path()?),
            };
            crate::ssh::bind_listener(&host, &piv_keys, Some(&socket_path))?
        };
        #[cfg(windows)]
        let ssh_listener = {
            let host = ssh_host.map(Ok).unwrap_or_else(default_ssh_socket_path)?;
            windows::PipeListener::bind(std::path::Path::new(&host))?
        };
        let backend = crate::ssh::agent::TumpaBackend::with_cache_and_piv(
            keystore_path,
            cache.clone(),
            piv_keys,
        );
        tokio::spawn(async move {
            if let Err(e) = crate::ssh::serve(ssh_listener, backend).await {
                eprintln!("SSH agent error: {}", e);
            }
        });
    }

    // GPG cache protocol listener
    let gpg_cache = cache.clone();
    loop {
        #[cfg(unix)]
        let accepted = listener.accept().await.map(|(stream, _)| stream);
        #[cfg(windows)]
        let accepted = listener.accept().await;
        match accepted {
            Ok(stream) => {
                let client_cache = gpg_cache.clone();
                let client_deduper = deduper.clone();
                let ttl = cache_ttl;
                tokio::spawn(async move {
                    if let Err(e) = handle_client(stream, client_cache, client_deduper, ttl).await {
                        log::debug!("Client error: {}", e);
                    }
                });
            }
            Err(e) => {
                log::warn!("Accept error: {}", e);
            }
        }
    }
}

async fn handle_client(
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    cache: Arc<Mutex<CredentialCache>>,
    deduper: Arc<PromptDeduper>,
    _ttl: u64,
) -> Result<()> {
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    let mut line = String::new();

    while reader.read_line(&mut line).await? > 0 {
        let response = if let Some(request) = protocol::parse_request(&line) {
            match request {
                protocol::Request::Get { cache_key } => {
                    let cache = cache.lock().map_err(|_| anyhow::anyhow!("Lock poisoned"))?;
                    match cache.get(&cache_key) {
                        Some(pass) => protocol::Response::Passphrase(pass.clone()),
                        None => protocol::Response::NotFound,
                    }
                }
                protocol::Request::Put {
                    cache_key,
                    passphrase,
                } => {
                    let mut cache = cache.lock().map_err(|_| anyhow::anyhow!("Lock poisoned"))?;
                    cache.store(&cache_key, passphrase);
                    protocol::Response::Ok
                }
                protocol::Request::Clear { cache_key } => {
                    let mut cache = cache.lock().map_err(|_| anyhow::anyhow!("Lock poisoned"))?;
                    cache.remove(&cache_key);
                    protocol::Response::Ok
                }
                protocol::Request::ClearAll => {
                    let mut cache = cache.lock().map_err(|_| anyhow::anyhow!("Lock poisoned"))?;
                    // sweep(0) drops every entry: cutoff = now, no entry's
                    // stored_at can be strictly greater than now.
                    let removed = cache.sweep(0);
                    log::info!("Cache cleared by client: {} entries removed", removed);
                    protocol::Response::Ok
                }
                protocol::Request::GetOrPrompt {
                    cache_key,
                    description,
                    prompt,
                    keyinfo,
                } => {
                    // 1. Cache hit short-circuits — no pinentry, no
                    //    deduper involvement.
                    let cached = {
                        let cache = cache.lock().map_err(|_| anyhow::anyhow!("Lock poisoned"))?;
                        cache.get(&cache_key).cloned()
                    };
                    if let Some(pass) = cached {
                        protocol::Response::Passphrase(pass)
                    } else if !is_desktop_session() {
                        // 2. Headless: no pinentry possible, tell the
                        //    client to use its own fallback path.
                        protocol::Response::PinentryUnavailable
                    } else {
                        // 3. Desktop session, cache miss: ask the
                        //    deduper to prompt (or join an in-flight
                        //    prompt for the same key).
                        let outcome = deduper
                            .prompt(&cache_key, description, prompt, keyinfo)
                            .await;
                        match outcome {
                            SharedOutcome::Got(pass) => protocol::Response::Passphrase(pass),
                            SharedOutcome::Cancelled => protocol::Response::Cancelled,
                            SharedOutcome::Unavailable => protocol::Response::PinentryUnavailable,
                            SharedOutcome::Err(msg) => protocol::Response::Err(msg),
                        }
                    }
                }
            }
        } else {
            protocol::Response::NotFound
        };

        let response_str = protocol::format_response(&response);
        writer.write_all(response_str.as_bytes()).await?;
        line.clear();
    }

    Ok(())
}
