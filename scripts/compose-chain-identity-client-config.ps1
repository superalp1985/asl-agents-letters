#requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ChainProfile,
    [Parameter(Mandatory)][string]$RegistryAddress,
    [Parameter(Mandatory)][string]$ExpectedRuntimeCodeHash,
    [string]$IdentityOnboardingTemplate,
    [ValidateSet('sponsor', 'self_pay', 'fallback')][string]$SubmissionMode,
    [string[]]$SponsorUrl = @(),
    [string]$SelfPaySigner,
    [string[]]$BeaconApiUrls = @(),
    [string[]]$ExecutionRpcUrls = @(),
    [Parameter(Mandatory)][string]$AslCore,
    [Parameter(Mandatory)][string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'

foreach ($path in @($ChainProfile, $AslCore)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Required input file was not found: $path"
    }
}

$profile = [IO.File]::ReadAllText([IO.Path]::GetFullPath($ChainProfile)) | ConvertFrom-Json
$chainId = [long]$profile.chain_id
if ($chainId -le 0 -or -not $profile.profile_id) {
    throw 'ChainProfile must identify a positive chain_id and profile_id.'
}

$executionEndpoints = if ($ExecutionRpcUrls.Count -gt 0) {
    @($ExecutionRpcUrls)
}
else {
    @($profile.execution_endpoints)
}
$beaconEndpoints = if ($BeaconApiUrls.Count -gt 0) {
    @($BeaconApiUrls)
}
else {
    @($profile.beacon_endpoints)
}
if ($executionEndpoints.Count -lt 2 -or $beaconEndpoints.Count -lt 2) {
    throw 'At least two execution RPCs and two Beacon APIs are required.'
}

if ($IdentityOnboardingTemplate) {
    if ($SubmissionMode -or $SponsorUrl.Count -gt 0 -or $SelfPaySigner) {
        throw 'Use either IdentityOnboardingTemplate or explicit submission parameters, not both.'
    }
    if (-not (Test-Path -LiteralPath $IdentityOnboardingTemplate -PathType Leaf)) {
        throw "Identity onboarding template was not found: $IdentityOnboardingTemplate"
    }
}
else {
    if (-not $SubmissionMode) {
        if ($SponsorUrl.Count -gt 0 -and $SelfPaySigner) { $SubmissionMode = 'fallback' }
        elseif ($SponsorUrl.Count -gt 0) { $SubmissionMode = 'sponsor' }
        elseif ($SelfPaySigner) { $SubmissionMode = 'self_pay' }
        else { throw 'Provide a sponsor URL, a self-pay signer, or an onboarding template.' }
    }
    if ($SubmissionMode -eq 'sponsor' -and $SponsorUrl.Count -eq 0) {
        throw 'Sponsor mode requires at least one -SponsorUrl.'
    }
    if ($SubmissionMode -eq 'self_pay' -and -not $SelfPaySigner) {
        throw 'Self-pay mode requires -SelfPaySigner.'
    }
    if ($SubmissionMode -eq 'fallback' -and $SponsorUrl.Count -eq 0 -and -not $SelfPaySigner) {
        throw 'Fallback mode requires a sponsor URL, a self-pay signer, or both.'
    }
}

$parentPath = [IO.Path]::GetFullPath((Split-Path -Parent $OutputDirectory))
if (-not (Test-Path -LiteralPath $parentPath -PathType Container)) {
    throw 'The parent directory of OutputDirectory must already exist.'
}
$outputPath = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $outputPath) {
    throw "OutputDirectory already exists; refusing to overwrite it: $outputPath"
}

$deploymentVerifier = Join-Path $PSScriptRoot 'verify-identity-registry-deployment.ps1'
foreach ($endpoint in $executionEndpoints) {
    $verified = & $deploymentVerifier `
        -RpcUrl $endpoint `
        -RegistryAddress $RegistryAddress `
        -ExpectedChainId $chainId `
        -ExpectedRuntimeCodeHash $ExpectedRuntimeCodeHash
    if (-not $verified.Verified) {
        throw "Registry verification failed at $endpoint."
    }
}

$python = Get-Command 'python3' -ErrorAction SilentlyContinue
if (-not $python) { $python = Get-Command 'python3.exe' -ErrorAction SilentlyContinue }
if (-not $python) { $python = Get-Command 'python' -ErrorAction SilentlyContinue }
if (-not $python) { $python = Get-Command 'python.exe' -ErrorAction SilentlyContinue }
if (-not $python) { throw 'Python 3 is required to query public Beacon APIs.' }

$stagingPath = Join-Path $parentPath ('.asl-chain-config-' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($stagingPath) | Out-Null
try {
    $networkOutput = Join-Path $stagingPath 'network-identity-v1.json'
    $onboardingOutput = Join-Path $stagingPath 'identity-onboarding-v1.json'
    $generatorArgs = @(
        (Join-Path $PSScriptRoot 'chain_config.py'),
        '--chain-profile', [IO.Path]::GetFullPath($ChainProfile),
        '--registry-address', $RegistryAddress,
        '--runtime-code-hash', $ExpectedRuntimeCodeHash,
        '--output', $networkOutput
    )
    foreach ($endpoint in $beaconEndpoints) {
        $generatorArgs += @('--beacon-api', $endpoint)
    }
    foreach ($endpoint in $executionEndpoints) {
        $generatorArgs += @('--execution-rpc', $endpoint)
    }
    & $python.Source @generatorArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Could not generate a quorum-verified chain configuration for $($profile.profile_id)."
    }

    if ($IdentityOnboardingTemplate) {
        [IO.File]::Copy(
            [IO.Path]::GetFullPath($IdentityOnboardingTemplate),
            $onboardingOutput
        )
    }
    else {
        $sponsors = @(
            foreach ($url in $SponsorUrl) {
                [ordered]@{
                    url = $url
                    allow_loopback_http = $false
                }
            }
        )
        $selfPay = if ($SelfPaySigner) {
            [ordered]@{ executable = $SelfPaySigner }
        }
        else {
            $null
        }
        $onboarding = [ordered]@{
            version = 1
            submission = [ordered]@{
                mode = $SubmissionMode
                sponsors = $sponsors
                self_pay = $selfPay
            }
            finality_timeout_seconds = 900
            finality_poll_seconds = 6
            publication_timeout_seconds = 30
        }
        $json = $onboarding | ConvertTo-Json -Depth 12
        [IO.File]::WriteAllText(
            $onboardingOutput,
            $json,
            [Text.UTF8Encoding]::new($false)
        )
    }

    & $AslCore --validate-network-configuration $networkOutput $onboardingOutput | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw 'asl-core rejected the composed network identity/onboarding configuration.'
    }
    [IO.Directory]::Move($stagingPath, $outputPath)
}
finally {
    if ([IO.Directory]::Exists($stagingPath)) {
        Remove-Item -LiteralPath $stagingPath -Recurse -Force
    }
}

Write-Output "Client configuration written for $($profile.profile_id): $outputPath"
