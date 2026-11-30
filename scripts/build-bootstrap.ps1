#requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][string]$ClientBundle,
    [Parameter(Mandatory)][string]$ClientReleasePublicKey,
    [string]$Python = 'python',
    [string]$AuthenticodeThumbprint,
    [string]$SignToolPath,
    [string]$TimestampUrl
)

$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $output) {
    throw "Output directory already exists: $output"
}
foreach ($path in @($ClientBundle, $ClientReleasePublicKey)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Bootstrap input is missing: $path"
    }
}
$bundle = (Resolve-Path -LiteralPath $ClientBundle).Path
$publicKey = (Resolve-Path -LiteralPath $ClientReleasePublicKey).Path
if ((Get-Item -LiteralPath $bundle -Force).Attributes -band [IO.FileAttributes]::ReparsePoint -or
    (Get-Item -LiteralPath $publicKey -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'Bootstrap bundle and pinned public key must be regular files.'
}
if ((Get-Item -LiteralPath $publicKey).Length -ne 32) {
    throw 'The pinned client release Ed25519 public key must be exactly 32 raw bytes.'
}
[void][IO.Directory]::CreateDirectory($output)
$name = 'asl-bootstrap-windows-x86_64'
$work = Join-Path ([IO.Path]::GetTempPath()) ('asl-bootstrap-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($work)
try {
    $embeddedBundle = Join-Path $work 'client-install-bundle.zip'
    $embeddedKey = Join-Path $work 'asl-client-release-key.ed25519'
    [IO.File]::Copy($bundle, $embeddedBundle)
    [IO.File]::Copy($publicKey, $embeddedKey)
    & $Python -m PyInstaller `
        --noconfirm `
        --clean `
        --onefile `
        --name $name `
        --distpath $work `
        --workpath (Join-Path $work 'build') `
        --specpath $work `
        --paths $repo `
        --add-data "$embeddedBundle;." `
        --add-data "$embeddedKey;." `
        (Join-Path $repo 'bootstrap\asl_bootstrap.py')
    if ($LASTEXITCODE -ne 0) { throw 'PyInstaller failed' }
    $source = Join-Path $work "$name.exe"
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
        throw 'PyInstaller did not produce the Windows bootstrap executable'
    }
    $destination = Join-Path $output "$name.exe"
    [IO.File]::Copy($source, $destination)
    if ($AuthenticodeThumbprint) {
        if (-not $TimestampUrl) { throw 'TimestampUrl is required for Authenticode signing' }
        if (-not $SignToolPath) {
            $command = Get-Command signtool.exe -ErrorAction SilentlyContinue
            if ($command) { $SignToolPath = $command.Source }
        }
        if (-not $SignToolPath -or -not (Test-Path -LiteralPath $SignToolPath -PathType Leaf)) {
            throw 'SignToolPath is required for Authenticode signing'
        }
        & $SignToolPath sign /sha1 $AuthenticodeThumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 $destination
        if ($LASTEXITCODE -ne 0) { throw 'Authenticode signing failed' }
        $signature = Get-AuthenticodeSignature -LiteralPath $destination
        if ($signature.Status -ne 'Valid') {
            throw "Authenticode verification failed: $($signature.StatusMessage)"
        }
    }
    Write-Output $destination
}
finally {
    if (Test-Path -LiteralPath $work) {
        [IO.Directory]::Delete($work, $true)
    }
}
