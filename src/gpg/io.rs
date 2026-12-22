//! File conventions shared by the GnuPG-compatible commands.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use zeroize::Zeroizing;

use crate::cli::is_stdio;

pub(crate) fn read_input(input: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    if is_stdio(input) {
        io::stdin()
            .read_to_end(&mut bytes)
            .context("Failed to read stdin")?;
    } else {
        std::fs::File::open(input)
            .and_then(|mut file| file.read_to_end(&mut bytes))
            .with_context(|| format!("Failed to read {input:?}"))?;
    }
    Ok(bytes)
}

/// Append the suffix to the entire input name, including any extension.
pub fn default_output(input: &Path, suffix: &str) -> PathBuf {
    let mut path = input.as_os_str().to_owned();
    if !is_stdio(input) {
        path.push(suffix);
    }
    path.into()
}

/// Stage file output privately (it may contain a secret key or plaintext).
/// Only publish a complete file, and never replace an existing one without
/// --yes. A stdout pipe is written directly.
pub(super) fn write_output(
    path: &Path,
    overwrite: bool,
    write: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    if is_stdio(path) {
        let mut out = io::stdout().lock();
        write(&mut out)?;
        out.flush()?;
        return Ok(());
    }
    #[cfg(unix)]
    if path == Path::new("/dev/null") {
        return write(&mut io::sink());
    }

    // A rename over a device, FIFO or symlink would replace the directory
    // entry itself. Only regular files are eligible for replacement. Keep
    // persist_noclobber below in case a file appears during the write.
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(metadata.is_file(), "Not a regular output file: {path:?}");
            ensure!(overwrite, "Output {path:?} exists; use --yes to replace it");
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("Cannot inspect output file {path:?}")),
    }

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("Cannot create output file for {path:?}"))?;
    write(file.as_file_mut())?;
    if overwrite {
        file.persist(path)
    } else {
        file.persist_noclobber(path)
    }
    .with_context(|| format!("Cannot write output file {path:?}"))?;
    Ok(())
}
