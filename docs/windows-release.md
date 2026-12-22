# Releasing Tumpa CLI for Windows from Fedora

GitHub Actions builds x64 MSVC executables and creates a draft release.
The maintainer signs the executables and builds the installer on Fedora.
Only publish the draft after testing the signed files on Windows.

## Download a test build from a branch

In GitHub Actions, choose **Build Windows executables** and click **Run
workflow**. Select the branch you want to test (the default is `main`) and
start the run. Under **Artifacts** on the completed run, download
`tumpa-cli-windows-x64-unsigned-<commit>`. The ZIP contains `tcli.exe`,
`tclig.exe` and `tumpa-pinentry.exe` at its root. This manual workflow
doesn't sign, tag or publish anything.

## Use the shared signing tools

On a machine with the shared tools in `~/.bin/windows-signing`, link the
dotenv file once from the repository root.

```bash
ln -s "$HOME/.bin/windows-signing/.envrc" .envrc
```

If you already have an `.envrc`, merge the settings into it instead.
`just` reads the file directly. Use dotenv assignments such as
`export JSIGN_JAR="${HOME}/.bin/windows-signing/jsign.jar"`. Shell commands
and `direnv allow` are unnecessary. Existing environment variables take
precedence. Keep the token PIN out of the file.

The shared file sets `WINDOWS_SIGNING_DIR`, `JSIGN_JAR`, `HARICA_PKCS11`,
`OPENSC_CONF`, `NSISDIR` and the certificate and timestamp settings below.
Windows recipes look in `$WINDOWS_SIGNING_DIR/bin` for `osslsigncode` and
`makensis` and in `$WINDOWS_SIGNING_DIR/lib64` for OpenSC. The library path
in `harica.cfg` must point to the installed PKCS#11 module. Leave
`WINDOWS_SIGNING_DIR` unset to use system tools.

Run this in the project whose name and URL should appear in the signature.
It prompts for the PIN once per batch, modifies the files in place and
verifies each signature and timestamp. Use copies to keep the originals.

```bash
just windows-sign "path/to/My App.exe" path/to/Setup.exe
```

## Prepare a new Fedora machine

Install Python 3.11 or newer, Java, curl, Git, just, GitHub CLI, NSIS and
osslsigncode. The Fedora rehearsal used NSIS 3.11, Jsign 7.6, OpenJDK 25
and osslsigncode 2.12. Download the pinned [Jsign release](https://github.com/ebourg/jsign/releases/tag/7.6)
into the shared directory once.

```bash
sudo dnf install mingw-nsis-base mingw32-nsis mingw64-nsis osslsigncode
mkdir -p -m 700 "$HOME/.bin/windows-signing"
export JSIGN_JAR="$HOME/.bin/windows-signing/jsign.jar"
curl -fLSs https://github.com/ebourg/jsign/releases/download/7.6/jsign-7.6.jar -o "$JSIGN_JAR"
echo "6cf58aa080e7ff82656f320cff8d4a3bff30408df8766806dcba3740dd839fa5  $JSIGN_JAR" | sha256sum --check
```

Confirm the device model. For a SafeNet eToken, install the matching
[HARICA middleware](https://www.harica.gr/en/guides/download-safenet-authentication-client/).
For an explicit PKCS#11 module, create a SunPKCS11 configuration outside the
repository with the correct library path and slot. Check the available slots
with the vendor tools. An example configuration follows.

```text
name = Harica
library = /absolute/path/to/vendor-pkcs11.so
slotListIndex = 0
```

Set `HARICA_PKCS11` to that configuration's absolute path. Leave it unset
to use Jsign's SafeNet `ETOKEN` support. With an explicit configuration,
list certificates interactively using

```bash
keytool -list -v -keystore NONE -storetype PKCS11 \
  -addprovider SunPKCS11 -providerarg "$HARICA_PKCS11"
```

Confirm the publisher, validity, code-signing usage and SHA-256 fingerprint
against your HARICA certificate. Save the exports for Jsign, the token
and the timestamp service in `~/.bin/windows-signing/.envrc` and link it as
shown above.

```bash
export HARICA_ALIAS='certificate alias'
export HARICA_SHA256='64 hex digits, optional colons'
export TSA_URL='your RFC 3161 service URL'
```

If needed, set `HARICA_CHAIN` to the absolute path of a public certificate
chain file for Jsign, and `AUTHENTICODE_CA` and `TSA_CA` to trusted PEM root
bundles for osslsigncode. Never export the PIN or put it in a configuration
file. Jsign receives it from a hidden terminal prompt. The release script
asks separately for the application binaries, uninstaller and installer.

Before using the real token for a release, sign a disposable copy of a known
test executable. Signing modifies the file in place.

```bash
just windows-sign /absolute/path/to/test-copy.exe
```

On a clean Windows machine, check the publisher and run
`signtool verify /pa /all /tw /v test-copy.exe`. Investigate any warnings.
The local SoftHSM rehearsal used a private test CA and timestamp server.
The actual HARICA module and Windows trust chain still require this check.

## Build a release candidate

1. Bump `Cargo.toml` and `Cargo.lock`, update the changelog and tag the
   reviewed commit. The Publish workflow expects a stable `vMAJOR.MINOR.PATCH`
   tag. **Pushing the tag triggers the release workflow.** It publishes
   to crates.io as its final step, after all builds, Windows attestation,
   and creation of the GitHub release draft succeed. Use a new version.
2. Wait for the Publish run to succeed. Record its numeric ID from the
   `/actions/runs/ID` URL. Check out the exact tag on Fedora.
3. Supply `GH_TOKEN` through your credential manager. Download needs Actions,
   Attestations and Contents read access. Draft upload needs Contents write
   access. All GitHub REST requests use curl. The GitHub CLI only verifies
   the downloaded Sigstore bundle. No GitHub app connection is needed.
4. Insert the signing token and run the following, replacing both examples.

```bash
just windows-release v0.7.0 123456789
just windows-verify v0.7.0
```

The build checks the run, tag, commit, signing workflow and attestation,
then extracts exactly six expected files. It signs all three executables,
creates the portable ZIP, signs the NSIS uninstaller before embedding it,
then signs the installer. It requires the pinned signer and a verified
timestamp for each file. No uploads occur during this step.

Find the installer, ZIP and Windows-only `SHA256SUMS` under
`target/windows-release/v0.7.0/`. Move an existing output directory aside
before rebuilding. Keep the tested output unchanged until upload.

## Test on Windows

Use a fresh Windows 11 VM account with Git for Windows and the Windows SDK
SignTool on PATH. Copy the release files and check out the matching source.
Run the test from a PowerShell terminal. Use a SHA-256 fingerprint without
colons. The script installs and removes the product.

```powershell
.\tests\windows-installer.ps1 -ReleaseDir C:\release -Version 0.7.0 -SignerSHA256 $fingerprint
```

Pass `-PreviousInstaller C:\previous.exe` for an upgrade test with the same
signing certificate. The script checks the signatures, timestamp, installed
payload, locked-file handling, PATH, PIN dialog, Git signing and removal.
Also test the interactive wizard, opt-in agent task at sign-in and an upgrade
with the agent running. Close the agent and retry if files are locked.

For WSL, install once more and run the following from the source checkout
in WSL Bash. Supply the actual Windows profile path.

```bash
bash tests/test_windows_wsl.sh '/mnt/c/Users/USERNAME/AppData/Local/Programs/Tumpa'
```

## Attach and publish

Optionally add a detached OpenPGP signature with
`gpg --armor --detach-sign target/windows-release/v0.7.0/SHA256SUMS`.
After the Windows checks pass, run

```bash
just windows-upload v0.7.0
```

This rechecks the local files, requires a matching draft and compares each
asset's GitHub SHA-256 digest with its local digest. It refuses to overwrite
existing assets. Review the draft, confirm the platform archives and signed
Windows files, then publish manually. Publication triggers the Homebrew update.

Run `python3 -B tests/test_windows_release.py` for the offline release checks.
