//! Enumerate connected OpenPGP smart cards.
//!
//! Invoked as `tcli --list-cards`. Prints a table of the ident,
//! manufacturer, serial, and cardholder name of every card visible
//! to wecanencrypt's PCSC enumeration. The IDENT column is the value
//! callers pass to `--card-ident` on `--upload-to-card` or
//! `--reset-card` (experimental-feature builds).
//!
//! Read-only: no PIN prompts, no APDU writes. One ATR-level read per
//! card (via `list_all_cards`) to populate `CardSummary`.

use std::time::Duration;

use anyhow::{bail, Context, Result};
use pcsc::{ReaderState, State};
use wecanencrypt::card::CardSummary;

use crate::pinentry::format_cardholder_name;

/// The PC/SC backend skips readers it cannot open. After a discovery
/// miss, check for exclusive access without opening the cards again.
pub(crate) fn check_reader_access() -> Result<()> {
    let ctx = pcsc::Context::establish(pcsc::Scope::User).context("Failed to connect to PC/SC")?;
    let mut readers: Vec<_> = ctx
        .list_readers_owned()?
        .into_iter()
        .map(|name| ReaderState::new(name, State::UNAWARE))
        .collect();
    if readers.is_empty() {
        return Ok(());
    }

    ctx.get_status_change(Duration::ZERO, &mut readers)?;
    if readers
        .iter()
        .any(|r| r.event_state().contains(State::EXCLUSIVE))
    {
        bail!(
            "Smartcard reader busy: another process has exclusive access. \
             Check for GnuPG's scdaemon or another application using the card."
        );
    }
    Ok(())
}

pub fn connected_cards() -> Result<Vec<CardSummary>> {
    let cards = wecanencrypt::card::list_all_cards()
        .map_err(|e| anyhow::anyhow!("Failed to enumerate OpenPGP cards: {e}"))?;
    if cards.is_empty() {
        check_reader_access()?;
    }
    Ok(cards)
}

pub fn cmd_list_cards() -> Result<()> {
    let cards = connected_cards()?;
    if cards.is_empty() {
        println!("No OpenPGP cards connected.");
        return Ok(());
    }

    // Compute column widths so long manufacturer names (e.g.
    // "Nitrokey GmbH") don't break alignment on Yubikey rows.
    let ident_w = cards
        .iter()
        .map(|c| c.ident.len())
        .max()
        .unwrap_or(0)
        .max("IDENT".len());
    let mfg_w = cards
        .iter()
        .map(|c| c.manufacturer_name.len())
        .max()
        .unwrap_or(0)
        .max("MANUFACTURER".len());
    let serial_w = cards
        .iter()
        .map(|c| c.serial_number.len())
        .max()
        .unwrap_or(0)
        .max("SERIAL".len());

    println!(
        "{:<iw$}  {:<mw$}  {:<sw$}  HOLDER",
        "IDENT",
        "MANUFACTURER",
        "SERIAL",
        iw = ident_w,
        mw = mfg_w,
        sw = serial_w,
    );
    for c in &cards {
        // OpenPGP card "Name of cardholder" is stored in the ICAO 9303
        // MRZ shape (SURNAME<<GIVEN_NAMES, e.g. `Das<<Kushal`). Convert
        // to human "Given Surname" form before rendering.
        let holder = c
            .cardholder_name
            .as_deref()
            .map(format_cardholder_name)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "(unset)".to_string());
        println!(
            "{:<iw$}  {:<mw$}  {:<sw$}  {}",
            c.ident,
            c.manufacturer_name,
            c.serial_number,
            holder,
            iw = ident_w,
            mw = mfg_w,
            sw = serial_w,
        );
    }
    Ok(())
}
