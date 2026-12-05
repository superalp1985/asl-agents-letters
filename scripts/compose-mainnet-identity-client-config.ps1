#requires -Version 7.0
[CmdletBinding()]
param(
    [string]$RpcUrl,
    [string[]]$BeaconApiUrls = @(),
    [string[]]$ExecutionRpcUrls = @(),
    [Parameter(Mandatory)][string]$RegistryAddress,
    [Parameter(Mandatory)][string]$ExpectedRuntimeCodeHash,
    [Parameter(Mandatory)][string]$IdentityOnboardingTemplate,
    [Parameter(Mandatory)][string]$AslCore,
    [Parameter(Mandatory)][string]$OutputDirectory
)

$profilePath = Join-Path $PSScriptRoot '..\specs\chain-profiles\ethereum-mainnet.json'
$profilePath = [IO.Path]::GetFullPath($profilePath)
$profile = [IO.File]::ReadAllText($profilePath) | ConvertFrom-Json
if ($ExecutionRpcUrls.Count -eq 0) {
    $primary = if ($RpcUrl) { $RpcUrl } else { [string]$profile.execution_endpoints[0] }
    $ExecutionRpcUrls = @($primary) + @(
        $profile.execution_endpoints |
            Where-Object { $_ -cne $primary } |
            Select-Object -First 1
    )
}

& (Join-Path $PSScriptRoot 'compose-chain-identity-client-config.ps1') `
    -ChainProfile $profilePath `
    -RegistryAddress $RegistryAddress `
    -ExpectedRuntimeCodeHash $ExpectedRuntimeCodeHash `
    -IdentityOnboardingTemplate $IdentityOnboardingTemplate `
    -BeaconApiUrls $BeaconApiUrls `
    -ExecutionRpcUrls $ExecutionRpcUrls `
    -AslCore $AslCore `
    -OutputDirectory $OutputDirectory
