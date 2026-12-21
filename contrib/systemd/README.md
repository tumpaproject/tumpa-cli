# systemd user units for tumpa-cli

Choose a **user service** to run at login on Linux. The combined unit
conflicts with each single-purpose unit. Disable the previous unit
when switching so only the selected service starts at login.

| Unit                          | Runs                       | GPG socket            | SSH socket                              |
|-------------------------------|----------------------------|-----------------------|-----------------------------------------|
| `tumpa-agent.service`         | `tcli agent --ssh`         | `~/.tumpa/agent.sock` | `$XDG_RUNTIME_DIR/tcli-ssh.sock`        |
| `tumpa-gpg-agent.service`     | `tcli agent`               | `~/.tumpa/agent.sock` | —                                       |
| `tumpa-ssh-agent.service`     | `tcli ssh-agent -H …`      | —                     | `$XDG_RUNTIME_DIR/tcli-ssh.sock`        |

`$XDG_RUNTIME_DIR` is usually `/run/user/$UID` on Linux.

## Install

The Debian package installs the units in `/usr/lib/systemd/user/`
with `/usr/bin/tcli`. Skip to [enabling the service](#enable-the-combined-agent-recommended).
A copy in `~/.config/systemd/user/` overrides the packaged unit.

For a Cargo installation, run from the source checkout:

```bash
mkdir -p ~/.config/systemd/user
cp contrib/systemd/*.service ~/.config/systemd/user/
systemctl --user daemon-reload
```

## Adjust the binary path

The source units call `%h/.cargo/bin/tcli`, which is where `cargo install
tumpa-cli` puts the binary. If yours is elsewhere (`/usr/local/bin/tcli`,
`/usr/bin/tcli`, a pkgsrc path, …), edit the `ExecStart=` line:

```bash
systemctl --user edit --full tumpa-agent.service
```

## Enable the combined agent (recommended)

```bash
systemctl --user enable --now tumpa-agent.service
systemctl --user status tumpa-agent.service
```

You should see `Agent listening on "/home/<user>/.tumpa/agent.sock"`
and `SSH_AUTH_SOCK=/run/user/<uid>/tcli-ssh.sock;` in the journal.

To tail the journal:

```bash
journalctl --user -u tumpa-agent.service -f
```

## Enable a single-purpose variant

```bash
systemctl --user enable --now tumpa-gpg-agent.service   # GPG only
# or
systemctl --user enable --now tumpa-ssh-agent.service   # SSH only
```

## Cache lifetime

`tcli agent` checks for expired entries once a minute. The default
lifetime is 1800 seconds (30 minutes). To set two hours for the combined
Debian service, run `systemctl --user edit tumpa-agent.service` and add:

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/tcli agent --ssh --cache-ttl 7200
```

For a Cargo installation, use `%h/.cargo/bin/tcli` in the drop-in.
Run `systemctl --user restart tumpa-agent.service` to apply the change.
Restarting clears cached credentials.

## Point your shell at the SSH socket

Create `~/.config/environment.d/tumpa-ssh-agent.conf` with:

```
SSH_AUTH_SOCK=${XDG_RUNTIME_DIR}/tcli-ssh.sock
```

systemd reads `environment.d` into the user session at login, so new
shells (bash, zsh, fish — anything started by the systemd user
manager) see `SSH_AUTH_SOCK`. Re-login, or `systemctl --user
daemon-reexec` and reopen your terminal, for it to take effect.

Existing TTY shells that predate the change can be fixed one-off:

```bash
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/tcli-ssh.sock"
```

Verify with:

```bash
ssh-add -L
```

## Optional: environment overrides

Each unit loads `~/.config/tumpa/env` if it exists. Good fit for:

```
PINENTRY_PROGRAM=/usr/bin/pinentry-gnome3
TUMPA_KEYSTORE=/home/alice/keys-alt.db
RUST_LOG=info
```

The combined and SSH-only services also accept `TUMPA_PIV_KEYS` for
[selected PIV keys](../../docs/ssh-piv.md). The cache-only service
rejects this setting. Restart the chosen service after editing the file.

**Do not** put `TUMPA_PASSPHRASE=…` here — it defeats the pinentry
prompt and puts your passphrase in a file readable by anyone who
compromises your account.

## Troubleshooting

**`ssh-add` reports a missing socket.**
`tcli socket ssh` prints the expected path even if the agent is down.
Check `systemctl --user cat tumpa-agent.service` and the user journal.
If the service exits with status 2 and rejects `--cache-ttl`, check
that `agent` precedes the options. On Debian, see
[restoring the packaged unit](../../docs/debian.md#a-local-service-overrides-the-packaged-unit).

**A smart card is missing from `ssh-add -l`.**
Run `tcli card status`. If another process has exclusive access, see
[Smartcard reader busy](../../docs/usage.md#smartcard-reader-busy).

**Service fails immediately with `Failed to bind …agent.sock`.**
An earlier `tcli agent` is still running, or another agent left a
stale socket. Check with `ps -fC tcli` and `ls ~/.tumpa/`. If stale,
remove the socket and PID file:
```bash
rm ~/.tumpa/agent.sock ~/.tumpa/agent.pid
```

**SSH still uses `gpg-agent` or the default `ssh-agent`.**
`SSH_AUTH_SOCK` in your current shell points somewhere else. Print it
(`echo $SSH_AUTH_SOCK`). Either log out and back in (so
`environment.d` takes effect) or export it manually per the section
above.

**`systemctl --user status` shows `code=exited, status=203/EXEC`.**
systemd can't find `tcli` — the ExecStart path is wrong. Edit the unit
and point it at your binary (`which tcli`).

**Agent runs fine but card PINs aren't prompted.**
`PINENTRY_PROGRAM` isn't set, or its binary doesn't exist. Set it in
`~/.config/tumpa/env` and restart the service.

## Distro-specific hardening

The shipped units leave three optional hardening directives commented
out:

```
# ProtectControlGroups=true
# ProtectKernelModules=true
# ProtectKernelTunables=true
```

They rely on unprivileged user namespaces. **Fedora** enables those by
default — uncomment all three for stricter sandboxing.
**Debian/Ubuntu** restrict unprivileged userns by default, so leaving
them enabled makes `systemctl --user start tumpa-agent.service` fail
(typical symptom: `code=exited, status=226/NAMESPACE` in the journal).
Keep the lines commented on those distros, or enable userns first:

```bash
# Debian/Ubuntu: persist the kernel toggle if you want the extra
# hardening.
sudo sysctl -w kernel.unprivileged_userns_clone=1
echo 'kernel.unprivileged_userns_clone=1' | sudo tee /etc/sysctl.d/99-userns.conf
```

## Uninstall

```bash
systemctl --user disable --now tumpa-agent.service
rm ~/.config/systemd/user/tumpa-*.service
systemctl --user daemon-reload
```
