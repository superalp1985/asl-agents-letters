#requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RpcUrl,
    [Parameter(Mandatory)][string]$RegistryAddress,
    [Parameter(Mandatory)][ValidateRange(1, [long]::MaxValue)][long]$ExpectedChainId,
    [Parameter(Mandatory)][string]$ExpectedRuntimeCodeHash,
    [Parameter(Mandatory)][string]$NetworkIdentityTemplate,
    [Parameter(Mandatory)][string]$IdentityOnboardingTemplate,
    [Parameter(Mandatory)][string]$AslCore,
    [Parameter(Mandatory)][string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'

foreach ($path in @($NetworkIdentityTemplate, $IdentityOnboardingTemplate, $AslCore)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Required input file was not found: $path"
    }
}
if (-not (Test-Path -LiteralPath (Split-Path -Parent ([IO.Path]::GetFullPath($OutputDirectory))) -PathType Container)) {
    throw 'The parent directory of OutputDirectory must already exist.'
}

$outputPath = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $outputPath) {
    throw "OutputDirectory already exists; refusing to overwrite it: $outputPath"
}

$network = [IO.File]::ReadAllText([IO.Path]::GetFullPath($NetworkIdentityTemplate)) | ConvertFrom-Json
if ($null -eq $network.resolver.consensus -or $null -eq $network.resolver.deployment) {
    throw 'NetworkIdentityTemplate must contain resolver.consensus and resolver.deployment.'
}
if ([long]$network.resolver.consensus.chain_id -ne $ExpectedChainId) {
    throw 'The network identity template consensus chain_id does not match ExpectedChainId.'
}

$deploymentVerifier = Join-Path $PSScriptRoot 'verify-identity-registry-deployment.ps1'
$verified = & $deploymentVerifier `
    -RpcUrl $RpcUrl `
    -RegistryAddress $RegistryAddress `
    -ExpectedChainId $ExpectedChainId `
    -ExpectedRuntimeCodeHash $ExpectedRuntimeCodeHash
if (-not $verified.Verified) {
    throw 'The deployed registry was not verified.'
}

$addressHex = $verified.RegistryAddress.Substring(2)
$hashHex = $verified.RuntimeCodeHash.Substring(2)
$addressBytes = @(
    for ($index = 0; $index -lt $addressHex.Length; $index += 2) {
        [Convert]::ToByte($addressHex.Substring($index, 2), 16)
    }
)
$hashBytes = @(
    for ($index = 0; $index -lt $hashHex.Length; $index += 2) {
        [Convert]::ToByte($hashHex.Substring($index, 2), 16)
    }
)

$network.resolver.deployment.chain_id = $verified.ChainId
$network.resolver.deployment.address = $addressBytes
$network.resolver.deployment.runtime_code_hash = $hashBytes
$networkJson = ConvertTo-Json -InputObject $network -Depth 100

$parentPath = Split-Path -Parent $outputPath
$stagingPath = Join-Path $parentPath ('.asl-client-config-' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($stagingPath) | Out-Null

try {
    $networkOutput = Join-Path $stagingPath 'network-identity-v1.json'
    $onboardingOutput = Join-Path $stagingPath 'identity-onboarding-v1.json'
    [IO.File]::WriteAllText($networkOutput, $networkJson, [Text.UTF8Encoding]::new($false))
    [IO.File]::Copy(
        [IO.Path]::GetFullPath($IdentityOnboardingTemplate),
        $onboardingOutput
    )

    & $AslCore --validate-network-configuration $networkOutput $onboardingOutput | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw 'asl-core rejected the composed network identity/onboarding configuration.'
    }

    [IO.Directory]::Move($stagingPath, $outputPath)
}
finally {
    if (Test-Path -LiteralPath $stagingPath -PathType Container) {
        Remove-Item -LiteralPath $stagingPath -Recurse -Force
    }
}

Write-Output "Client configuration written to $outputPath"
