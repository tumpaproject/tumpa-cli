# Build the Windows distribution with the MSVC Rust toolchain.
param([switch]$DebugBuild, [string]$Target)
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '../..')
try {
    $buildArgs = @('build', '--locked', '--bin', 'tcli', '--bin', 'tclig')
    $metadata = cargo metadata --locked --format-version 1 --no-deps | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed' }
    $outDir = $metadata.target_directory
    if ($Target) {
        $buildArgs += @('--target', $Target)
        $outDir = Join-Path $outDir $Target
    }
    if ($DebugBuild) {
        $outDir = Join-Path $outDir 'debug'
    } else {
        $buildArgs += '--release'
        $outDir = Join-Path $outDir 'release'
    }
    & cargo @buildArgs
    if ($LASTEXITCODE -ne 0) { throw 'Cargo build failed' }

    $compiler = Join-Path $env:WINDIR 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
    $helper = Join-Path $outDir 'tumpa-pinentry.exe'
    $source = Join-Path $PSScriptRoot 'TumpaPinentry.cs'
    & $compiler /nologo /target:winexe /optimize+ /warnaserror+ /reference:System.Windows.Forms.dll /reference:System.Drawing.dll "/out:$helper" $source
    if ($LASTEXITCODE -ne 0) { throw 'Windows pinentry build failed' }
} finally {
    Pop-Location
}
