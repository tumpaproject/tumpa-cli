# Run in a disposable Windows VM with SignTool on PATH.
param(
    [Parameter(Mandatory)] [string]$ReleaseDir,
    [Parameter(Mandatory)] [string]$Version,
    [Parameter(Mandatory)] [ValidatePattern('^[0-9a-fA-F]{64}$')] [string]$SignerSHA256,
    [string]$PreviousInstaller
)
$ErrorActionPreference = 'Stop'
$ReleaseDir = (Resolve-Path -LiteralPath $ReleaseDir).Path
$setup = Join-Path $ReleaseDir "Tumpa-CLI-$Version-x64-Setup.exe"
$zip = Join-Path $ReleaseDir "tumpa-cli-$Version-windows-x86_64.zip"
$dir = Join-Path $env:LOCALAPPDATA 'Programs\Tumpa'
$arp = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\TumpaCLI'
$store = Join-Path $env:USERPROFILE '.tumpa'
if ((Test-Path $dir) -or (Test-Path $arp) -or (Test-Path $store) -or
    (Test-Path 'HKCU:\Software\Tumpa\CLI')) {
    throw 'Use a fresh Windows test account without an existing Tumpa installation or keystore'
}

function Assert-Signed([string]$File) {
    & signtool.exe verify /pa /all /tw /v $File
    if ($LASTEXITCODE -ne 0) { throw "Signature verification failed for $File" }
    $signature = Get-AuthenticodeSignature -LiteralPath $File
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = [BitConverter]::ToString($sha.ComputeHash($signature.SignerCertificate.RawData)).Replace('-', '')
    } finally { $sha.Dispose() }
    if ($hash -ne $SignerSHA256 -or !$signature.TimeStamperCertificate) {
        throw "Unexpected signer or missing timestamp on $File"
    }
}

function Invoke-Setup([string]$File, [bool]$ExpectFailure = $false) {
    $proc = Start-Process -FilePath $File -ArgumentList '/S' -Wait -PassThru
    if (($proc.ExitCode -ne 0) -ne $ExpectFailure) {
        throw "Unexpected exit code $($proc.ExitCode) for $File"
    }
}

Assert-Signed $setup
$originalPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$temp = Join-Path ([IO.Path]::GetTempPath()) ("tumpa-test-" + [guid]::NewGuid())
Expand-Archive -LiteralPath $zip -DestinationPath $temp
New-Item -ItemType Directory -Path $store | Out-Null
$sentinel = Join-Path $store 'installer-test.txt'
Set-Content -LiteralPath $sentinel -Value 'preserve me'
try {
    if ($PreviousInstaller) {
        Assert-Signed $PreviousInstaller
        Invoke-Setup $PreviousInstaller
    }
    Invoke-Setup $setup
    $lock = [IO.File]::Open((Join-Path $dir 'tclig.exe'), 'Open', 'Read', 'None')
    try { Invoke-Setup $setup $true } finally { $lock.Dispose() }
    Invoke-Setup $setup
    if ((Get-ItemProperty $arp).DisplayVersion -ne $Version) { throw 'Incorrect installed version' }
    $entries = [Environment]::GetEnvironmentVariable('Path', 'User') -split ';'
    if (@($entries | Where-Object { $_ -eq $dir }).Count -ne 1) { throw 'Expected one PATH entry' }
    foreach ($name in 'tcli.exe','tclig.exe','tumpa-pinentry.exe','tumpa-wsl','LICENSE','windows.md') {
        $installed = Join-Path $dir $name
        $portable = Join-Path $temp $name
        if ((Get-FileHash $installed).Hash -ne (Get-FileHash $portable).Hash) {
            throw "ZIP and installer disagree on $name"
        }
        if ($name.EndsWith('.exe')) { Assert-Signed $installed }
    }
    foreach ($name in 'tcli.exe','tclig.exe') {
        & (Join-Path $dir $name) --version
        if ($LASTEXITCODE -ne 0) { throw "$name failed" }
    }
    & "$PSScriptRoot/windows-pinentry.ps1" -BinDir $dir
    & "$PSScriptRoot/windows-git.ps1" -BinDir $dir
    if ($LASTEXITCODE -ne 0) { throw 'Git signing or verification failed' }
    $uninstaller = Join-Path $dir 'uninstall.exe'
    Assert-Signed $uninstaller
    Invoke-Setup $uninstaller
    if ((Test-Path $arp) -or (Test-Path $dir)) { throw 'Incomplete removal' }
    if ([Environment]::GetEnvironmentVariable('Path', 'User') -cne $originalPath) {
        throw 'User PATH changed after removal'
    }
    if ((Get-Content $sentinel) -ne 'preserve me') { throw 'User data changed' }
} finally {
    Remove-Item -LiteralPath $temp -Recurse -Force
    Remove-Item -LiteralPath $sentinel -ErrorAction SilentlyContinue
    if ((Test-Path $store) -and !(Get-ChildItem -Force $store)) {
        Remove-Item -LiteralPath $store
    }
}
