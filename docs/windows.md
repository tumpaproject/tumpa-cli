# Windows and WSL

Windows runs `tcli.exe`, `tclig.exe`, and the agent. Both PowerShell and WSL Git can use the same Windows keystore, PIN prompt, and YubiKey. Leave the YubiKey attached to Windows with its OpenPGP (CCID) interface enabled. The card backend uses the Windows Smart Card service. [PC/SC platform support](https://docs.rs/pcsc-sys/latest/pcsc_sys/)

## Windows requirements

Both the installer and the portable ZIP require the **Microsoft Visual C++
Redistributable (x64)**. The x86 package alone is insufficient. If the
current x64 runtime is already installed, skip these steps.

1. [Download the x64 Redistributable from Microsoft](https://aka.ms/vc14/vc_redist.x64.exe).
   The same download is available on the last screen of Tumpa Setup.
2. Run `vc_redist.x64.exe`, accept Microsoft's license terms and select
   **Install**. Approve the administrator prompt or ask your administrator
   to install it. Restart Windows if prompted.
3. After installing or extracting Tumpa, open a new PowerShell window and
   run `tcli.exe --version` and `tclig.exe --version`.

If either command exits silently, run `$LASTEXITCODE` immediately afterward.
The value `-1073741515` (`0xC0000135`) means Windows could not find a required
DLL. If `VCRUNTIME140.dll` is missing, install the x64 runtime or select
**Repair** in the Microsoft installer. You can do this after installing Tumpa.

## Install on Windows

Run the x64 installer to install Tumpa for your account in
`%LOCALAPPDATA%\Programs\Tumpa`. Adding the directory to your user PATH is
selected by default. You can also enable the SSH agent at sign-in. Leave
that option off if you already manage the agent yourself.

On the last screen, select **Open the Git and WSL guide in Notepad** and
click **Finish** to read this guide. To find it later, press **Win+R**, enter
`%LOCALAPPDATA%\Programs\Tumpa`, and press **Enter**. Open `windows.md`
with Notepad.

Before upgrading or removing Tumpa, stop the agent if it is running.

- If you started it in a terminal, press **Ctrl+C** in that window.
- If you enabled startup in the installer, open **Task Scheduler** from
  Start and select **Task Scheduler Library**. Right-click the running
  **Tumpa CLI Agent** task for your account and choose **End**. This stops
  the current session and keeps the task enabled for the next sign-in.
- If you registered the task manually using the instructions below, its
  name is **Tumpa Agent**.

If the installer is waiting for files to close, click **Retry**.
Use **Settings → Apps →
Installed apps** to uninstall. Your keystore and Git configuration are
preserved. The installer and uninstaller support `/S` for silent operation.

For a portable installation, extract the Windows x64 ZIP into a directory
you control, for example `C:\Tools\tumpa`, and add it to your user PATH.
Start a new PowerShell and check both commands.

```powershell
tcli.exe --version
tclig.exe --version
```

To build from source, install stable Rust for `x86_64-pc-windows-msvc`, Visual Studio Build Tools with **Desktop development with C++**, and the Windows SDK. From the repository root run the following in a Developer PowerShell. The executables are in `target\release`.

```powershell
.\contrib\windows\build.ps1
```

## Set up the YubiKey

With the YubiKey plugged in, import the **public OpenPGP certificate** corresponding to its signing key. Use the primary fingerprint from `tcli.exe list` for Git. The default database is `%USERPROFILE%\.tumpa\keys.db`. The secret signing key stays on the YubiKey.

```powershell
tcli.exe card status
tcli.exe import '.\my public key.asc'
tcli.exe list
```

If the card is missing, check that Windows can see its smart card reader and that the card has not been attached to WSL using USB forwarding.

Keep `tumpa-pinentry.exe` beside `tcli.exe` and `tclig.exe`. When a command needs a PIN or passphrase, a masked Tumpa dialog opens on your Windows desktop, including for Git commands from WSL. Press Enter to submit or Esc to cancel. The helper uses Windows Forms from .NET Framework 4.x. The build script compiles it with the Framework compiler included with 64-bit Windows.

To select another pinentry, set `PINENTRY_PROGRAM` to its full Windows path before starting the agent or client. If the bundled helper is unavailable, Tumpa also checks the Gpg4win and GnuPG `bin` directories under Program Files.

## Start the native agent

In a separate PowerShell, run the agent in the foreground. Leave that window open during use. Ctrl+C stops it and discards its in-memory credentials.

```powershell
tcli.exe agent --ssh
```

If you enabled startup in the installer, the scheduled task is named
`Tumpa CLI Agent` followed by your Windows user SID. Skip the manual
registration below.

To start the agent automatically at sign-in with a portable installation, close the foreground agent and register a scheduled task from your Windows account. The interactive logon lets the agent open the PIN dialog on your desktop. Set the execution time limit to zero so the agent can run throughout a long login session.

```powershell
$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute (Get-Command tcli.exe).Source -Argument 'agent --ssh'
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName 'Tumpa Agent' -Action $action -Trigger $trigger -Principal $principal -Settings $settings
Start-ScheduledTask -TaskName 'Tumpa Agent'
```

Use `Get-ScheduledTask -TaskName 'Tumpa Agent'` to check the state and `Stop-ScheduledTask -TaskName 'Tumpa Agent'` to stop it.

The cache and SSH endpoints are local named pipes scoped to your Windows account. The Windows clients find the cache automatically, including when started by WSL. Use `tcli.exe agent` for the cache alone. To use the SSH endpoint with **Windows OpenSSH**, run the following in the PowerShell where you run SSH.

```powershell
$env:SSH_AUTH_SOCK = (tcli.exe socket ssh)
& "$env:WINDIR\System32\OpenSSH\ssh-add.exe" -L
```

The SSH identity on an OpenPGP card comes from its authentication key. Import its matching public certificate before starting the agent. Use `tcli.exe cache clear` to discard cached credentials while keeping the agent running. WSL's native Linux SSH client expects a Unix socket. From WSL, use Windows `ssh.exe` for this named-pipe agent, as follows.

```bash
SSH_AUTH_SOCK="$(tcli.exe socket ssh | tr -d '\r')" \
    WSLENV="SSH_AUTH_SOCK/w${WSLENV:+:$WSLENV}" ssh.exe user@host
```

## Sign with Git for Windows

Run these commands in the repository whose commits you want to sign. Replace the sample fingerprint with the full fingerprint of your certificate. Use `--global` on each `git config` command if you want the settings for all Windows repositories.

```powershell
git config gpg.format openpgp
git config gpg.openpgp.program (Get-Command tclig.exe).Source
git config user.signingkey 'YOUR_FULL_OPENPGP_FINGERPRINT'
git config commit.gpgsign true
```

For your next commit, run `git commit -S`, enter the user PIN when prompted, and touch the YubiKey if its signing slot requires touch. Check the resulting commit with `git verify-commit HEAD`. A public-only keystore lets you confirm the hardware path by removing the YubiKey after signing. The commit should still verify, and signing with that key should require reconnecting the card. [Git signing configuration](https://git-scm.com/docs/git-config)

## Use the Windows programs from WSL

Enable WSL's Windows executable interoperability. In WSL Bash, put the directory containing the EXEs on PATH if it is not already inherited from Windows. Install the supplied Bash wrapper under both command names. The example uses a portable install. With the installer, replace `/mnt/c/Tools/tumpa` with `/mnt/c/Users/USERNAME/AppData/Local/Programs/Tumpa` in both lines.

```bash
export PATH="$HOME/.local/bin:/mnt/c/Tools/tumpa:$PATH"
wrapper="/mnt/c/Tools/tumpa/tumpa-wsl"
install -Dm755 "$wrapper" "$HOME/.local/bin/tcli"
install -Dm755 "$wrapper" "$HOME/.local/bin/tclig"
command -v tcli tclig tcli.exe tclig.exe
tcli card status
tcli list
```

Keep the PATH setting in your shell startup file. Both wrappers run the EXE directly, so pipes and redirections carry the original bytes and Git receives the EXE's exit status. For file operands, use Windows paths or convert Linux paths with `wslpath -aw`. You can also use stdin when the command accepts `-`.

```bash
tcli describe "$(wslpath -aw "$HOME/my public key.asc")"
tcli import - < "$HOME/my public key.asc"
```

Configure **WSL Git** with the absolute Linux path to the `tclig` wrapper. If Windows and WSL access the same checkout, the local Git config is shared. In that case put the program path in each environment's own global Git config and remove any repository-local program override that takes precedence.

```bash
git config --global gpg.openpgp.program "$HOME/.local/bin/tclig"
git config gpg.format openpgp
git config user.signingkey 'YOUR_FULL_OPENPGP_FINGERPRINT'
git config commit.gpgsign true
```

Sign your next commit with `git commit -S` and check it with `git verify-commit HEAD`. During verification the wrapper converts Git's temporary signature filename to a Windows path, including files under the distro's `/tmp`. The signed payload is read from stdin. [WSL file and executable interoperability](https://learn.microsoft.com/en-us/windows/wsl/filesystems)
