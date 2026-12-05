#requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Account,
    [string]$Keystore,
    [string]$RpcUrl,
    [string[]]$BeaconApiUrls = @(),
    [string[]]$ExecutionRpcUrls = @(),
    [string]$IdentityOnboardingTemplate,
    [ValidateSet('sponsor', 'self_pay', 'fallback')][string]$SubmissionMode,
    [string[]]$SponsorUrl = @(),
    [string]$SelfPaySigner,
    [Parameter(Mandatory)][string]$AslCore,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [switch]$Broadcast,
    [ValidateRange(1, 3600)][int]$FinalityTimeoutSeconds = 1800,
    [ValidateRange(1, 60)][int]$PollSeconds = 6
)

$profilePath = [IO.Path]::GetFullPath(
    (Join-Path $PSScriptRoot '..\specs\chain-profiles\ethereum-mainnet.json')
)
$profile = [IO.File]::ReadAllText($profilePath) | ConvertFrom-Json
if ($ExecutionRpcUrls.Count -eq 0 -and $RpcUrl) {
    $ExecutionRpcUrls = @($RpcUrl) + @(
        $profile.execution_endpoints |
            Where-Object { $_ -cne $RpcUrl } |
            Select-Object -First 1
    )
}

$arguments = @{
    Account = $Account
    ChainProfile = $profilePath
    AslCore = $AslCore
    OutputDirectory = $OutputDirectory
    FinalityTimeoutSeconds = $FinalityTimeoutSeconds
    PollSeconds = $PollSeconds
}
if ($Keystore) { $arguments.Keystore = $Keystore }
if ($BeaconApiUrls.Count -gt 0) { $arguments.BeaconApiUrls = $BeaconApiUrls }
if ($ExecutionRpcUrls.Count -gt 0) { $arguments.ExecutionRpcUrls = $ExecutionRpcUrls }
if ($IdentityOnboardingTemplate) { $arguments.IdentityOnboardingTemplate = $IdentityOnboardingTemplate }
if ($SubmissionMode) { $arguments.SubmissionMode = $SubmissionMode }
if ($SponsorUrl.Count -gt 0) { $arguments.SponsorUrl = $SponsorUrl }
if ($SelfPaySigner) { $arguments.SelfPaySigner = $SelfPaySigner }
if ($Broadcast) { $arguments.Broadcast = $true }

& (Join-Path $PSScriptRoot 'deploy-and-compose-chain-identity.ps1') @arguments
