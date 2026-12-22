//! OpenPGP armor conversion. One input may contain several separate blocks.

use std::io::{Read, Write};
use std::path::Path;

use anyhow::{ensure, Result};
use pgp::armor::{BlockType, Dearmor, DearmorOptions};
use pgp::packet::PacketHeader;
use pgp::types::Tag;
use zeroize::Zeroizing;

use super::io::{default_output, read_input, write_output};

pub fn dearmor(
    input: &Path,
    output: Option<&Path>,
    overwrite: bool,
    mut status: impl Write,
) -> Result<()> {
    let data = read_input(input)?;
    let bytes = if is_binary(&data) {
        data
    } else {
        let mut bytes = Zeroizing::new(Vec::new());
        // Validate every footer before publishing even the first byte.
        if let Err(e) = blocks(&data).and_then(|mut blocks| {
            blocks.try_for_each(|block| decode_into(block, &mut bytes, false))
        }) {
            writeln!(status, "[GNUPG:] NODATA 1")?;
            writeln!(status, "{}", super::GENERAL_FAILURE)?;
            return Err(e);
        }
        bytes
    };
    let default = default_output(input, ".gpg");
    write_output(output.unwrap_or(&default), overwrite, |out| {
        out.write_all(&bytes)?;
        Ok(())
    })
}

/// Like GnuPG, pass through data that starts with an OpenPGP packet
/// header. A high bit alone also matches unrelated text, e.g. a UTF-8 BOM.
pub(crate) fn is_binary(data: &[u8]) -> bool {
    PacketHeader::try_from_reader(data).is_ok_and(|header| {
        !matches!(
            header.tag(),
            Tag::Invalid(_) | Tag::UnassignedCritical(_) | Tag::UnassignedNonCritical(_)
        )
    })
}

/// Decode armor envelopes independently. An invalid footer or checksum
/// must not consume the next key block when importing a whole file.
pub(crate) fn blocks(data: &[u8]) -> Result<impl Iterator<Item = &[u8]>> {
    const BEGIN: &[u8] = b"-----BEGIN PGP ";
    let mut starts = data
        .windows(BEGIN.len())
        .enumerate()
        .filter_map(|(i, s)| (s == BEGIN && (i == 0 || data[i - 1] == b'\n')).then_some(i))
        .peekable();
    ensure!(starts.peek().is_some(), "no valid OpenPGP data found");
    Ok(std::iter::from_fn(move || {
        let start = starts.next()?;
        let end = starts.peek().copied().unwrap_or(data.len());
        Some(&data[start..end])
    }))
}

pub(crate) fn decode_into(block: &[u8], decoded: &mut Vec<u8>, keys_only: bool) -> Result<()> {
    let mut reader = Dearmor::with_options(block, DearmorOptions::new().enable_crc24_check());
    // The parser's detailed header errors can include the raw input.
    reader
        .read_header()
        .map_err(|_| anyhow::anyhow!("Invalid OpenPGP armor header"))?;
    if keys_only {
        ensure!(
            matches!(
                reader.typ,
                Some(BlockType::PublicKey | BlockType::PrivateKey | BlockType::File)
            ),
            "Expected an OpenPGP key block"
        );
    }
    let len = reader
        .read_to_end(decoded)
        .map_err(|_| anyhow::anyhow!("Invalid OpenPGP armor or checksum"))?;
    ensure!(len > 0, "Empty OpenPGP armor block");
    Ok(())
}
