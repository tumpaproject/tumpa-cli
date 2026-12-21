//! GnuPG's explicit passphrase and status streams.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;

use anyhow::{ensure, Context, Result};
use zeroize::Zeroizing;

#[derive(clap::Args, Default)]
#[group(multiple = false)]
pub struct PassphraseArgs {
    /// Read the symmetric passphrase from the first line on FD (0 for stdin).
    #[clap(long, value_name = "FD")]
    passphrase_fd: Option<i32>,

    /// Read the symmetric passphrase from the first line of FILE.
    #[clap(long, value_name = "FILE")]
    passphrase_file: Option<PathBuf>,

    /// Symmetric passphrase. Prefer --passphrase-fd to avoid exposure in process listings.
    #[clap(long, value_name = "STRING", allow_hyphen_values = true)]
    passphrase: Option<String>,
}

impl PassphraseArgs {
    pub fn is_set(&self) -> bool {
        self.passphrase_fd.is_some() || self.passphrase_file.is_some() || self.passphrase.is_some()
    }

    pub fn read(self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        if let Some(value) = self.passphrase {
            return Ok(Some(Zeroizing::new(value.into_bytes())));
        }
        let reader: Box<dyn BufRead> = if let Some(fd) = self.passphrase_fd {
            passphrase_reader(fd)?
        } else if let Some(path) = self.passphrase_file {
            Box::new(BufReader::new(File::open(&path).with_context(|| {
                format!("Cannot open passphrase file {path:?}")
            })?))
        } else {
            return Ok(None);
        };
        // GnuPG treats passphrase files and descriptors as byte streams.
        // Preserve spaces and bytes outside UTF-8.
        let mut line = Zeroizing::new(Vec::new());
        let n = reader
            .take(65537)
            .read_until(b'\n', &mut line)
            .context("Cannot read passphrase")?;
        ensure!(n <= 65536, "Passphrase line too long");
        if line.ends_with(b"\n") {
            line.pop();
            #[cfg(windows)]
            if line.ends_with(b"\r") {
                line.pop();
            }
        }
        ensure!(!line.contains(&0), "NUL in passphrase");
        Ok(Some(line))
    }
}

fn passphrase_reader(fd: i32) -> Result<Box<dyn BufRead>> {
    #[cfg(windows)]
    if fd == 0 {
        // Windows stdin is a shared Rust buffer. The message may follow
        // the passphrase on the same stream.
        return Ok(Box::new(io::stdin().lock()));
    }
    // dup shares the original offset. Never read past the newline: a
    // second command may need the next line, or stdin may be the payload.
    Ok(Box::new(BufReader::with_capacity(1, duplicate(fd)?)))
}

pub fn status(fd: Option<i32>) -> Result<Box<dyn Write>> {
    Ok(match fd {
        None => Box::new(io::sink()),
        Some(1) => Box::new(io::stdout()),
        Some(2) => Box::new(io::stderr()),
        Some(other) => Box::new(duplicate(other)?),
    })
}

#[cfg(unix)]
fn duplicate(fd: i32) -> Result<File> {
    use std::os::fd::FromRawFd;

    // SAFETY: fcntl checks the supplied integer descriptor for validity
    // and returns a fresh descriptor or -1. Only adopt the fresh one.
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        return Err(io::Error::last_os_error()).context("Cannot duplicate file descriptor");
    }
    // SAFETY: we have sole ownership of the successful duplicate.
    Ok(unsafe { File::from_raw_fd(copy) })
}

#[cfg(windows)]
fn duplicate(fd: i32) -> Result<File> {
    anyhow::bail!("Non-standard file descriptor {fd} is unsupported on Windows")
}
