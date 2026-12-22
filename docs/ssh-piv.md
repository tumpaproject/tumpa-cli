# PIV over SSH

On Linux and macOS, Tumpa can serve existing YubiKey PIV keys on the
same SSH socket as OpenPGP and OpenSSH keys. PIV is disabled by default.
It requires PC/SC, a local Unix socket and, for keys that require a PIN,
a working local pinentry. On Linux, make sure `pcscd` is available.

## Select an existing key

Use the two-digit hexadecimal slot on your token. The supported slots are
`9A`, `9C`, `9D`, `9E` and `82` through `95`. The supported algorithm is
ECDSA P-256 (`ecdsa-sha2-nistp256`). These commands read public data
without a PIN or touch. They do not provision keys or change card settings.

```sh
tcli piv status 9A
```

Check the serial number, slot, algorithm, SSH fingerprint, origin and PIN
and touch policies. Missing metadata is shown as `unknown`. Tumpa reads
the public key from slot metadata or the slot's certificate object. If
both provide a key, they must agree. PIV needs no OpenPGP certificate or
`tcli card link`.

Copy the full `SHA256:` fingerprint from the intended token. Use a new
output file for the public key. If only one key is present in that slot,
the fingerprint argument to `ssh-export` is optional.

```sh
fp='SHA256:REPLACE_WITH_THE_SSH_FINGERPRINT'
tcli piv ssh-export 9A "$fp" > ~/.ssh/yk-sudo.pub
ssh-keygen -lf ~/.ssh/yk-sudo.pub
```

Compare the exported fingerprint with `status`. Repeat for each backup
token and use a separate public-key file. Two tokens can use the same
slot with different fingerprints.

## Start one agent

Stop any service already using the socket before starting a foreground
agent. For the credential cache and SSH together:

```sh
tcli agent --ssh --piv-key "9A=$fp"
```

For SSH alone:

```sh
sock="$(tcli socket ssh)"
tcli ssh-agent -H "unix://$sock" --piv-key "9A=$fp"
```

Repeat `--piv-key` for additional keys, or set `TUMPA_PIV_KEYS` to a
comma-separated list with no spaces. Command-line selections override
the environment list. For example, with two independently enrolled keys:

```sh
backup='SHA256:REPLACE_WITH_THE_BACKUP_FINGERPRINT'
export TUMPA_PIV_KEYS="9A=$fp,9A=$backup"
tcli agent --ssh
```

On Linux, the [systemd user services](../contrib/systemd/README.md)
read `~/.config/tumpa/env`. Put the literal selection there, without
`export` or shell variables:

```ini
TUMPA_PIV_KEYS=9A=SHA256:REPLACE_WITH_THE_SSH_FINGERPRINT
```

Restart `tumpa-agent.service` or `tumpa-ssh-agent.service` with
`systemctl --user restart`. The cache-only service cannot serve PIV.
On macOS, add `TUMPA_PIV_KEYS` to the `EnvironmentVariables` dictionary
of the [Aqua LaunchAgent](usage.md#manual-launchagent-cargo-install--non-homebrew)
and reload it. Shell exports do not configure an already running service.

In another terminal, select the SSH socket. For a custom `-H`, use its
actual path without the `unix://` prefix.

```sh
export SSH_AUTH_SOCK="$(tcli socket ssh)"
ssh-add -l
ssh-add -T ~/.ssh/yk-sudo.pub
```

Listing keys requires no PIN or touch. `ssh-add -T` requests and verifies
a real signature. Each public key appears once. A selected fingerprint
is reserved for PIV, even when a matching private key is available on
disk. If the token disappears or the slot changes, the agent refuses
that signature. Other identities remain available.

## PIN and touch

The token enforces its policies. Selection does not require a particular
origin or policy. For example, `ONCE` can keep the PIN verified across
signatures, while `ALWAYS` for touch requires a fresh touch for each
signature. Removal, reset or switching to OpenPGP can end verification.
With a cached touch policy the token may accept several requests per touch.

Enter the PIV PIN only in the local **PIV PIN** dialog. Tumpa does not
store it, accept it from `TUMPA_PASSPHRASE` or send it through the
credential socket. `--cache-ttl` and `tcli cache clear` have no effect on
the token's verification state. A rejected PIN consumes a retry. The
agent fails that request without resubmitting the PIN. Check the local
agent log before trying again.

If the token reports no PIN policy, Tumpa first asks it to sign.
Some keys allow this even if the shared PIN is blocked. A refusal
can mean that a PIN is required or that a touch timed out. In that
case the local PIN dialog may offer one retry. Cancel if you did
not request the signature.

For details, see [reader and PIN lifetime](adr/0013-ssh-reader-lifecycle.md)
and [PIV key selection and authorization](adr/0014-piv-ssh-authorization.md).

A touch authorizes a key operation. The agent cannot establish the
remote command, destination or purpose of a signature from the request.
Touch notifications are best effort. Decline unexpected requests.

## Example: SSH login and remote sudo on Debian

This example uses an OpenPGP RSA authentication subkey with touch off
for login and a different PIV key for `sudo`. At enrollment, verify each
PIV key on its token, including the backup:

```sh
ykman piv keys info 9a
tcli piv status 9a
```

For this example require `GENERATED`, PIN `ONCE` and touch `ALWAYS`.
Resolve any unknown or conflicting values before enrollment. An SSH
public key and a valid signature alone cannot establish hardware origin
or a touch requirement.

**Forward only to trusted hosts.** A process with access to the
forwarded socket, including remote root, can request signatures from
all identities the agent serves. `IdentitiesOnly` limits login attempts;
it does not filter forwarded identities. Forward only the SSH socket.
The separate Tumpa credential socket can return cached secrets.

Use an explicit login public key in `~/.ssh/config`. Add a second
`IdentityFile` for a backup login key if needed.

```sshconfig
Host admin-box
    HostName admin.example.org
    User alice
    IdentityAgent SSH_AUTH_SOCK
    IdentitiesOnly yes
    IdentityFile ~/.ssh/yk-login.pub
    ForwardAgent yes
```

### Server policy

Keep a working recovery shell open. The following is an example for
an existing sudo user on a host with `libpam-ssh-agent-auth` and SSH
agent forwarding enabled. Review local PAM and sudoers rules first.

- Put only the login keys in `~alice/.ssh/authorized_keys`.
- Put only the enrolled PIV public keys, one per line, in
  `/etc/security/yk-pilot/alice`. Root owns the directory (mode `0755`)
  and file (mode `0600`). Alice must not be able to replace either.
- Create root-owned `/etc/pam.d/yk-pilot-alice` with this line:

```pam
auth required pam_ssh_agent_auth.so file=/etc/security/yk-pilot/alice
```

Make root-owned copies of the host's `sudo` and `sudo-i` PAM services
as `/etc/pam.d/sudo-yubikey-alice` and
`/etc/pam.d/sudo-yubikey-alice-i`. Preserve account and session
controls. In each copy replace password authentication, including
`@include common-auth`, with this authentication rule, with no password
fallback:

```pam
auth include yk-pilot-alice
```

Use `visudo -f /etc/sudoers.d/99-alice-yubikey` to set:

```sudoers
Defaults:alice env_keep += "SSH_AUTH_SOCK"
Defaults:alice timestamp_timeout=0, passwd_tries=1
Defaults:alice pam_service="sudo-yubikey-alice"
Defaults:alice pam_login_service="sudo-yubikey-alice-i"
```

Require `PASSWD:` for Alice's existing command grants. Audit overlapping
rules, `NOPASSWD:`, `!authenticate` and exempt groups. Validate the full
configuration with `visudo -c`. The timestamp setting forces a new
authentication for each `sudo` invocation. A `sudo -i` shell stays
privileged until exit.

### Verify the deployment

Locally check each identity, then open a fresh connection:

```sh
ssh-add -l
ssh-add -T ~/.ssh/yk-login.pub
ssh-add -T ~/.ssh/yk-sudo.pub
ssh -o ControlPath=none admin-box
```

Expect login without touch. On the remote host, check the forwarded
fingerprints and test both sudo services:

```sh
ssh-add -l
sudo id -u
sudo id -u
env -u SSH_AUTH_SOCK sudo id -u
sudo -i
```

Each ordinary invocation should print `0` after a separate touch.
The command without a socket must fail. `sudo -i` should require another
touch; exit the privileged shell. Check that withholding touch and using
an agent with only the login key both deny access. A PAM rejection can
appear as `sudo: 1 incorrect password attempt`.

From a new local terminal, check that login still works without
forwarding and `sudo id -u` fails in that session:

```sh
ssh -a -o ControlPath=none admin-box
```

Repeat with each token alone and both connected. After removing a token,
check `ssh-add -l` and confirm that its `ssh-add -T` fails. Reinsert it,
test again, and verify an OpenPGP Git signature after PIV use. If a reader
is busy, check for exclusive access by `scdaemon` or another client before
retrying. Keep the recovery shell until all checks pass.
