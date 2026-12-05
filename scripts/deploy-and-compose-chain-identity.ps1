#requires -Version 7.0
[CmdletBinding()]
param(
    [string]$Account,
    [string]$Keystore,
    [ValidateSet('ethereum-mainnet', 'ethereum-sepolia')]
    [string]$Network = 'ethereum-sepolia',
    [string]$ChainProfile,
    [string[]]$BeaconApiUrls = @(),
    [string[]]$ExecutionRpcUrls = @(),
    [string]$IdentityOnboardingTemplate,
    [ValidateSet('sponsor', 'self_pay', 'fallback')][string]$SubmissionMode,
    [string[]]$SponsorUrl = @(),
    [string]$SelfPaySigner,
    [Parameter(Mandatory)][string]$AslCore,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [switch]$Broadcast,
    [string]$ResumeFrom,
    [ValidateRange(1, 3600)][int]$FinalityTimeoutSeconds = 1800,
    [ValidateRange(1, 60)][int]$PollSeconds = 6
)

$ErrorActionPreference = 'Stop'
if ($ResumeFrom) {
    if ($Broadcast) {
        throw 'ResumeFrom reuses an already broadcast transaction; do not pass -Broadcast.'
    }
    if (-not (Test-Path -LiteralPath $ResumeFrom -PathType Leaf)) {
        throw "Deployment resume record was not found: $ResumeFrom"
    }
}
else {
    if (-not $Broadcast) {
        throw 'Deployment broadcasts a chain transaction and may spend that network native asset. Add -Broadcast to authorize it.'
    }
    if ([string]::IsNullOrWhiteSpace($Account)) {
        throw 'A Foundry account alias is required for a new deployment.'
    }
}
if (-not $ChainProfile) {
    $ChainProfile = Join-Path $PSScriptRoot "..\specs\chain-profiles\$Network.json"
}
$ChainProfile = [IO.Path]::GetFullPath($ChainProfile)
foreach ($path in @($ChainProfile, $AslCore)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Required input file was not found: $path"
    }
}
if ($Keystore -and -not (Test-Path -LiteralPath $Keystore -PathType Leaf)) {
    throw "Foundry keystore was not found: $Keystore"
}

$profile = [IO.File]::ReadAllText([IO.Path]::GetFullPath($ChainProfile)) | ConvertFrom-Json
$chainId = [long]$profile.chain_id
if ($chainId -le 0 -or -not $profile.profile_id) {
    throw 'Chain profile must identify a positive chain ID and profile ID.'
}
if ($IdentityOnboardingTemplate) {
    if (-not (Test-Path -LiteralPath $IdentityOnboardingTemplate -PathType Leaf)) {
        throw "Identity onboarding template was not found: $IdentityOnboardingTemplate"
    }
    if ($SubmissionMode -or $SponsorUrl.Count -gt 0 -or $SelfPaySigner) {
        throw 'Use either IdentityOnboardingTemplate or explicit submission parameters, not both.'
    }
}
else {
    if (-not $SubmissionMode) {
        if ($SponsorUrl.Count -gt 0 -and $SelfPaySigner) { $SubmissionMode = 'fallback' }
        elseif ($SponsorUrl.Count -gt 0) { $SubmissionMode = 'sponsor' }
        elseif ($SelfPaySigner) { $SubmissionMode = 'self_pay' }
        else { throw 'Provide a sponsor URL, a self-pay signer, or an onboarding template before broadcasting.' }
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
if ($Keystore -and -not (Test-Path -LiteralPath $Keystore -PathType Leaf)) {
    throw "Foundry keystore was not found: $Keystore"
}
$outputPath = [IO.Path]::GetFullPath($OutputDirectory)
$outputParent = Split-Path -Parent $outputPath
if (-not (Test-Path -LiteralPath $outputParent -PathType Container)) {
    throw 'The parent directory of OutputDirectory must already exist.'
}
if (Test-Path -LiteralPath $outputPath) {
    throw "OutputDirectory already exists; refusing to broadcast into an existing output: $outputPath"
}
$pendingPath = if ($ResumeFrom) {
    [IO.Path]::GetFullPath($ResumeFrom)
}
else {
    "$outputPath.pending.json"
}
if (-not $ResumeFrom -and (Test-Path -LiteralPath $pendingPath)) {
    throw "An unfinished deployment record already exists; resume it with -ResumeFrom '$pendingPath'."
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
if ($executionEndpoints.Count -lt 2 -or $executionEndpoints.Count -gt 4) {
    throw 'Provide two to four execution RPC endpoints.'
}
if ($beaconEndpoints.Count -lt 2 -or $beaconEndpoints.Count -gt 4) {
    throw 'Provide two to four Beacon API endpoints.'
}
foreach ($set in @(@($executionEndpoints), @($beaconEndpoints))) {
    $hosts = foreach ($endpoint in $set) {
        $uri = [Uri]$endpoint
        if ($uri.Scheme -cne 'https' -or -not $uri.Host) {
            throw "Provider endpoint must use HTTPS: $endpoint"
        }
        $uri.DnsSafeHost.ToLowerInvariant()
    }
    if (@($hosts | Select-Object -Unique).Count -ne $set.Count) {
        throw 'Each provider quorum must use distinct HTTPS hosts.'
    }
}

$outputPath = [IO.Path]::GetFullPath($OutputDirectory)
$outputParent = Split-Path -Parent $outputPath
if (-not (Test-Path -LiteralPath $outputParent -PathType Container)) {
    throw 'The parent directory of OutputDirectory must already exist.'
}
if (Test-Path -LiteralPath $outputPath) {
    throw "OutputDirectory already exists; refusing to overwrite it: $outputPath"
}

$cast = Get-Command cast -ErrorAction Stop
foreach ($endpoint in $executionEndpoints) {
    $endpointChainIdText = & $cast.Source chain-id --rpc-url $endpoint
    if ($LASTEXITCODE -ne 0) {
        throw "Could not read chain ID from execution endpoint $endpoint; no transaction was sent."
    }
    $endpointChainId = [long]::Parse(
        ($endpointChainIdText | Out-String).Trim(),
        [Globalization.CultureInfo]::InvariantCulture
    )
    if ($endpointChainId -ne $chainId) {
        throw "Chain profile $($profile.profile_id) expects chain ID $chainId, but $endpoint reports $endpointChainId. No transaction was sent."
    }
}

$contractRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\contracts'))
if (-not (Test-Path -LiteralPath (Join-Path $contractRoot 'foundry.toml') -PathType Leaf)) {
    throw 'contracts/foundry.toml was not found.'
}

if ($ResumeFrom) {
    $deployment = [IO.File]::ReadAllText($pendingPath) | ConvertFrom-Json -AsHashtable
    if ($deployment.version -ne 1 -or
        $deployment.profile_id -cne $profile.profile_id -or
        [long]$deployment.chain_id -ne $chainId) {
        throw 'Resume record does not match the selected chain profile.'
    }
    $registryAddress = [string]$deployment.registry_address
    $transactionHash = [string]$deployment.deployment_transaction_hash
}
else {
    $forge = Get-Command forge -ErrorAction Stop
    Push-Location -LiteralPath $contractRoot
    try {
        $forgeArgs = @(
            'create',
            'src/IdentityRegistry.sol:IdentityRegistry',
            '--rpc-url', $executionEndpoints[0],
            '--account', $Account,
            '--chain-id', $chainId.ToString([Globalization.CultureInfo]::InvariantCulture),
            '--json',
            '--broadcast'
        )
        if ($Keystore) {
            $forgeArgs += @('--keystore', (Resolve-Path -LiteralPath $Keystore).Path)
        }
        $deployOutput = & $forge.Source @forgeArgs
        if ($LASTEXITCODE -ne 0) {
            throw 'Foundry contract deployment failed.'
        }
    }
    finally {
        Pop-Location
    }

    $deployment = ($deployOutput | Out-String | ConvertFrom-Json)
    $registryAddress = [string]$deployment.deployedTo
    $transactionHash = [string]$deployment.transactionHash
    $pendingRecord = [ordered]@{
        version = 1
        profile_id = $profile.profile_id
        chain_id = $chainId
        deployment_transaction_hash = $transactionHash
        registry_address = $registryAddress
    }
    [IO.File]::WriteAllText(
        $pendingPath,
        (($pendingRecord | ConvertTo-Json -Depth 8) + "`n"),
        [Text.UTF8Encoding]::new($false)
    )
}
if ($registryAddress -notmatch '^0x[0-9a-fA-F]{40}$' -or
    $transactionHash -notmatch '^0x[0-9a-fA-F]{64}$') {
    throw 'Deployment record did not contain a valid contract address and transaction hash.'
}

$deploymentTransactionHash = $transactionHash
if ($ResumeFrom) {
    $pendingPath = [IO.Path]::GetFullPath($ResumeFrom)
    if (-not (Test-Path -LiteralPath $pendingPath -PathType Leaf)) {
        throw "ResumeFrom record disappeared: $pendingPath"
    }
}

function Invoke-ExecutionRpc {
    param(
        [Parameter(Mandatory)][string]$Endpoint,
        [Parameter(Mandatory)][string]$Method,
        [Parameter(Mandatory)][object[]]$Params
    )

    $body = @{
        jsonrpc = '2.0'
        id = 1
        method = $Method
        params = $Params
    } | ConvertTo-Json -Depth 8 -Compress
    $response = Invoke-RestMethod -Method Post -Uri $Endpoint `
        -ContentType 'application/json' -Body $body -TimeoutSec 20
    if ($response.jsonrpc -cne '2.0' -or $response.id -ne 1 -or $null -ne $response.error) {
        throw "Execution RPC $Method failed at $Endpoint."
    }
    return $response.result
}

$receiptDeadline = [DateTimeOffset]::UtcNow.AddSeconds($FinalityTimeoutSeconds)
$receipt = $null
while ([DateTimeOffset]::UtcNow -lt $receiptDeadline) {
    try {
        $candidate = Invoke-ExecutionRpc $executionEndpoints[0] `
            'eth_getTransactionReceipt' @($transactionHash)
        if ($null -ne $candidate) {
            $receipt = $candidate
            break
        }
    }
    catch {
        Write-Verbose "Receipt is not available yet from the deployment endpoint."
    }
    Start-Sleep -Seconds $PollSeconds
}
if ($null -eq $receipt) {
    throw "Transaction was broadcast but no receipt arrived before timeout: $transactionHash"
}
if ($receipt.status -cne '0x1' -or $receipt.contractAddress -ine $registryAddress) {
    throw "Deployment transaction failed or returned an unexpected contract address: $transactionHash"
}
$receiptBlock = [Convert]::ToUInt64(([string]$receipt.blockNumber).Substring(2), 16)

$finalityDeadline = [DateTimeOffset]::UtcNow.AddSeconds($FinalityTimeoutSeconds)
$runtimeCodeHash = $null
$finalizedBlock = $null
while ([DateTimeOffset]::UtcNow -lt $finalityDeadline) {
    $quorumReady = $true
    $candidateHash = $null
    $candidateFinalizedBlock = [uint64]::MaxValue
    foreach ($endpoint in $executionEndpoints) {
        try {
            $finalized = Invoke-ExecutionRpc $endpoint 'eth_getBlockByNumber' @('finalized', $false)
            $finalizedNumber = [Convert]::ToUInt64(([string]$finalized.number).Substring(2), 16)
            if ($finalizedNumber -lt $receiptBlock) {
                $quorumReady = $false
                break
            }
            $candidateFinalizedBlock = [Math]::Min($candidateFinalizedBlock, $finalizedNumber)
            $canonical = Invoke-ExecutionRpc $endpoint 'eth_getBlockByNumber' @(
                $receipt.blockNumber, $false
            )
            if ($canonical.hash -ine $receipt.blockHash) {
                throw "Deployment receipt is not canonical at $endpoint."
            }
            $code = [string](Invoke-ExecutionRpc $endpoint 'eth_getCode' @(
                $registryAddress, 'finalized'
            ))
            if ($code -notmatch '^0x(?:[0-9a-fA-F]{2})+$') {
                throw "No registry runtime code was found at finalized state on $endpoint."
            }
            $hash = (& $cast.Source keccak $code | Out-String).Trim()
            if ($LASTEXITCODE -ne 0 -or $hash -notmatch '^0x[0-9a-fA-F]{64}$') {
                throw "Could not hash finalized registry runtime code reported by $endpoint."
            }
            if ($null -ne $candidateHash -and $candidateHash -ine $hash) {
                throw 'Execution providers disagree on finalized registry runtime code.'
            }
            $candidateHash = $hash
        }
        catch {
            $quorumReady = $false
            Write-Verbose ("Finality quorum not ready: {0}" -f $_.Exception.Message)
            break
        }
    }
    if ($quorumReady -and $null -ne $candidateHash) {
        $runtimeCodeHash = $candidateHash
        $finalizedBlock = $candidateFinalizedBlock
        break
    }
    Start-Sleep -Seconds $PollSeconds
}
if ($null -eq $runtimeCodeHash) {
    throw "Deployment transaction is not finalized and cross-verified. Address=$registryAddress Tx=$transactionHash"
}

Write-Output "Profile: $($profile.profile_id) (chain ID $chainId)"
Write-Output "Finalized registry: $registryAddress"
Write-Output "Deployment transaction: $transactionHash"
Write-Output "Finalized execution block: $finalizedBlock"
Write-Output "Runtime code hash: $runtimeCodeHash"

$configStagingPath = Join-Path $outputParent ('.asl-chain-client-' + [Guid]::NewGuid().ToString('N'))
$composeArgs = @{
    ChainProfile = $ChainProfile
    RegistryAddress = $registryAddress
    ExpectedRuntimeCodeHash = $runtimeCodeHash
    BeaconApiUrls = $beaconEndpoints
    ExecutionRpcUrls = $executionEndpoints
    AslCore = $AslCore
    OutputDirectory = $configStagingPath
}
if ($IdentityOnboardingTemplate) {
    $composeArgs.IdentityOnboardingTemplate = $IdentityOnboardingTemplate
}
else {
    if ($SubmissionMode) { $composeArgs.SubmissionMode = $SubmissionMode }
    if ($SponsorUrl.Count -gt 0) { $composeArgs.SponsorUrl = $SponsorUrl }
    if ($SelfPaySigner) { $composeArgs.SelfPaySigner = $SelfPaySigner }
}
& (Join-Path $PSScriptRoot 'compose-chain-identity-client-config.ps1') @composeArgs

$record = [ordered]@{
    version = 1
    profile_id = $profile.profile_id
    chain_id = $chainId
    deployment_transaction_hash = $transactionHash
    registry_address = $registryAddress
    receipt_block = $receiptBlock
    finalized_execution_block = $finalizedBlock
    runtime_code_hash = $runtimeCodeHash
}
[IO.File]::WriteAllText(
    (Join-Path $configStagingPath 'deployment-result.json'),
    (($record | ConvertTo-Json -Depth 8) + "`n"),
    [Text.UTF8Encoding]::new($false)
)
[IO.Directory]::Move($configStagingPath, $outputPath)
if ($pendingPath -ieq "$outputPath.pending.json") {
    [IO.File]::Delete($pendingPath)
}
Write-Output "Chain identity assets are ready: $outputPath"
