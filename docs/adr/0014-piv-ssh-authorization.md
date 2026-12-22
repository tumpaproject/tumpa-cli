# ADR 0014 · Select and authorize PIV keys for SSH

## Status

Accepted. Extends [ADR 0001](0001-ssh-agent-support.md) and
[ADR 0011](0011-serve-openssh-disk-keys.md).

## Date

2026-12-22

## Context

Several tokens may use slot 9A. A selected key can also have a software
copy. The agent needs to distinguish those cases and preserve the
operator's choice of signing device. Older tokens can provide a public
key through a certificate while omitting its PIN and touch policies.

## Decision

Require local selection by slot and OpenSSH SHA-256 fingerprint. Reserve
that fingerprint for PIV for the lifetime of the agent, even when the
token is absent. Check the slot's public point against its certificate
when both are available. Verify each returned P-256 signature against
the selected public key before returning it to the SSH client.

On Unix require a local Unix socket for PIV. The combined agent binds
the credential socket first. Before the SSH binding library removes
an existing path, reject non-sockets and compare the device and inode
with the credential socket. This also covers relative paths and
symlinked parent directories.

### PIN and touch

When metadata describes the PIN policy, follow it and consult the token's
verification state as needed. When the policy is unknown, request the
signature first. A key with a custom NEVER policy can work even if the
shared PIN is blocked. Assuming the default for a slot would prevent
that operation.

An empty authorization refusal can indicate either a missing PIN or a
touch timeout. If the PIN status permits a prompt, explain both outcomes
and offer one retry through local pinentry. Cancellation, rejected PIN,
malformed replies and transport errors end the request. Never submit the
same PIN twice.

Release the PC/SC transaction before prompting. In the new transaction
check the slot, public key and reported serial again before sending
the PIN. Keep the PIN out of the agent cache and clear its temporary
buffers after use. The token controls how long verification lasts.

## Consequences

An unknown policy may require an extra card command and an explicit
retry. A duplicate key on disk cannot take over while the token is
missing. Operators can select separate backup keys as described in
[PIV over SSH](../ssh-piv.md). [ADR 0013](0013-ssh-reader-lifecycle.md)
describes how ordinary listings preserve a PIV session.

The [Linux simulator](../../tests/test_piv_agent.py) exercises
certificate-only 9A and 9E keys, blocked PINs, cancellation, touch
timeouts, card replacement during pinentry and socket aliases.
