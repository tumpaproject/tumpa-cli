# Exercise Git for Windows' actual signing and verification subprocesses.
# Sign a tag on a blob in a disposable repository. No commit is needed.
param([string]$BinDir = "$PSScriptRoot/../target/debug")

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$tcli = (Resolve-Path "$BinDir/tcli.exe").Path
$tclig = (Resolve-Path "$BinDir/tclig.exe").Path
$fixture = (Resolve-Path "$PSScriptRoot/keys/v4_x25519_cs_primary.asc").Path
$testDir = Join-Path ([IO.Path]::GetTempPath()) ("tumpa git " + [guid]::NewGuid())
$originalStore = $env:TUMPA_KEYSTORE
$originalPassphrase = $env:TUMPA_PASSPHRASE
New-Item -ItemType Directory -Path $testDir | Out-Null
Push-Location $testDir
try {
    $env:TUMPA_KEYSTORE = Join-Path $testDir 'test keys.db'
    $env:TUMPA_PASSPHRASE = 'redhat'
    & $tcli import $fixture
    git init --quiet
    git config user.name 'Windows test'
    git config user.email windows@example.invalid
    git config user.signingkey 605D5E93B30357B5F15378D3102F0E908B001D4F
    git config gpg.format openpgp
    git config gpg.openpgp.program $tclig
    $blob = git hash-object -w $fixture
    git tag -s -m 'Windows signing test' windows-test $blob
    git verify-tag windows-test
} finally {
    Pop-Location
    $env:TUMPA_KEYSTORE = $originalStore
    $env:TUMPA_PASSPHRASE = $originalPassphrase
    # Delete only the unique directory created by this invocation.
    if ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($testDir)) -eq [IO.Path]::GetTempPath().TrimEnd('\')) {
        Remove-Item -Recurse -Force -LiteralPath $testDir
    }
}
