# ADR 0013 · Track SSH identities by reader and card generation

## Status

Accepted. This decision does not override
[ADR 0003](0003-on-demand-card-cache.md). It describes how the on-demand
cache handles reader changes and tokens that share OpenPGP and PIV.

## Date

2026-12-22

## Context

An SSH client can request a signature without listing identities first.
The token might have moved since the previous request. On a dual token,
the OpenPGP authentication slot can change while the PIV public key
stays the same. Importing a certificate can also change the identities
the agent can serve without any change on the token.

Selecting OpenPGP on every listing can end a PIV PIN ONCE session.
Keeping the OpenPGP snapshot indefinitely hides changes to the card.

## Decision

Check PC/SC presence before listing or routing a signature. Reuse a
reader only when its name, event count and answer to reset (ATR) match.
Retire absent and exclusively held readers. If enumeration fails, retire
all readers and let the next request rebuild the set.

Resolve a cached key against the remaining readers. Discover keys on a
miss before sending a signing command. A client can therefore move a
token and immediately request a signature on its new reader. After
dispatch, return the outcome to the client. A transport failure can
occur after the card has already performed the operation.

### Mixed tokens

Keep one operation lock per reader across key validation, prompting
and signing. A listing can use the last published identities of a busy
reader. Neither a prompt nor a touch wait holds the registry lock.

On idle readers, read the selected PIV slots. Defer OpenPGP selection
on a listing only while the same PIV identities remain in a session
that has signed successfully. A fresh PIV SELECT clears this hint.
Always retry an unread slot and resolve the local certificate again.
On a signing miss for a key outside the PIV selection, read OpenPGP
again even if it was previously empty.

### PIN lifetime

Check the OpenPGP card identifier and authentication fingerprint in the
transaction that verifies the PIN. Evict the old PIN before replacing a
slot that disappeared, changed or became unreadable. Invalidate the slot
on a failed identity check. A rejected PIN is removed immediately and
the retry path respects the card's remaining attempts.

The slot and credential cache share a lock order. Take the slot lock
first, check that the authenticated identity is still current, then
store the PIN. Removal follows the same order. A signature that completes
after removal cannot restore the evicted PIN.

## Consequences

Direct requests pay for a PC/SC presence check. No background poller is
needed. During an uninterrupted PIV session a listing can briefly retain
the last known OpenPGP identity. The next OpenPGP operation checks the
card. Switching applications can require a fresh PIV PIN.

The Linux [reader tests](../../tests/test_piv_agent.py) cover direct
signing after a move. The [mixed-token tests](../../tests/test_piv_openpgp.py)
cover a reset, in-place changes, certificate import and PIN eviction
after a failed read. A Rust unit test covers a late cache write.
