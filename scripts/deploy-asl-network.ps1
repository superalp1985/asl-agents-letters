#requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$NodeManifest,
    [Parameter(Mandatory)][string]$SshPrivateKey,
    [string]$InfraPackage,
    [string]$InfraReleaseSigningKey,
    [string]$ClientReleaseSigningKey,
    [string]$LinuxAptDependenciesDirectory,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$PinnedInfraReleaseKeySha256,
    [string]$WslDistribution = 'ASL-Jammy',
    [Parameter(Mandatory)][string]$SeedSigningKey,
    [string]$Account,
    [string]$Keystore,
    [ValidateSet('ethereum-mainnet', 'ethereum-sepolia')][string]$Network = 'ethereum-sepolia',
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
    [string]$ResumeDirectory,
    [ValidateRange(1, 3600)][int]$FinalityTimeoutSeconds = 1800,
    [ValidateRange(1, 60)][int]$PollSeconds = 6
)

$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$repoPrefix = $repo.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
foreach ($path in @($NodeManifest, $SshPrivateKey, $SeedSigningKey, $AslCore)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Required deployment input was not found: $path"
    }
}
foreach ($path in @($SshPrivateKey, $SeedSigningKey, $InfraReleaseSigningKey, $ClientReleaseSigningKey)) {
    if ($path -and [IO.Path]::GetFullPath($path).StartsWith(
        $repoPrefix,
        [StringComparison]::OrdinalIgnoreCase
    )) {
        throw 'Private keys must stay outside the repository.'
    }
}
$privateKeyPaths = @($SshPrivateKey, $SeedSigningKey)
if ($InfraReleaseSigningKey) { $privateKeyPaths += $InfraReleaseSigningKey }
if ($ClientReleaseSigningKey) { $privateKeyPaths += $ClientReleaseSigningKey }
if ($Keystore) { $privateKeyPaths += $Keystore }
$privateKeyPaths = @($privateKeyPaths | ForEach-Object { [IO.Path]::GetFullPath($_) })
if (@($privateKeyPaths | Select-Object -Unique).Count -ne $privateKeyPaths.Count) {
    throw 'SSH, infra-release, client-release, seed-signing and Foundry keys must use separate files.'
}
if ($InfraPackage -and -not (Test-Path -LiteralPath $InfraPackage -PathType Leaf)) {
    throw "InfraPackage was not found: $InfraPackage"
}
if (-not $InfraPackage -and -not $InfraReleaseSigningKey -and -not $ResumeDirectory) {
    throw 'Pass a signed InfraPackage, or an external InfraReleaseSigningKey to build the package in WSL.'
}
if ($InfraPackage -and $InfraReleaseSigningKey) {
    throw 'Pass a prebuilt signed InfraPackage or an InfraReleaseSigningKey for a local WSL build, not both.'
}
if ($InfraReleaseSigningKey -and -not (Test-Path -LiteralPath $InfraReleaseSigningKey -PathType Leaf)) {
    throw "Infra release signing key was not found: $InfraReleaseSigningKey"
}
if ($ClientReleaseSigningKey -and -not (Test-Path -LiteralPath $ClientReleaseSigningKey -PathType Leaf)) {
    throw "Client release signing key was not found: $ClientReleaseSigningKey"
}
if (-not $ResumeDirectory -and -not $Broadcast) {
    throw 'A new registry transaction spends the selected network native asset. Add -Broadcast to authorize it.'
}
if (-not $ResumeDirectory -and -not $Account) {
    throw 'A Foundry account alias is required for a new registry deployment.'
}

function ConvertTo-BashLiteral {
    param([Parameter(Mandatory)][string]$Value)
    if ($Value.Contains("'")) {
        throw 'WSL build paths containing a single quote are unsupported.'
    }
    return "'$Value'"
}

function ConvertTo-WslPath {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Distribution
    )
    $wsl = Get-Command 'wsl.exe' -ErrorAction Stop
    $converted = & $wsl.Source --distribution $Distribution --exec wslpath -a $Path
    if ($LASTEXITCODE -ne 0 -or -not $converted) {
        throw "WSL could not map path: $Path"
    }
    return ([string]($converted | Out-String)).Trim()
}

function Get-Ed25519PublicKeySha256 {
    param([Parameter(Mandatory)][string]$PrivateKey)

    $openssl = Get-Command 'openssl.exe' -ErrorAction Stop
    $temporaryDirectory = Join-Path ([IO.Path]::GetTempPath()) (
        'asl-client-key-' + [Guid]::NewGuid().ToString('N')
    )
    [void][IO.Directory]::CreateDirectory($temporaryDirectory)
    $derPath = Join-Path $temporaryDirectory 'public.der'
    try {
        & $openssl.Source pkey -in ([IO.Path]::GetFullPath($PrivateKey)) `
            -pubout -outform DER -out $derPath
        if ($LASTEXITCODE -ne 0) {
            throw 'Could not derive the client release signing public key.'
        }
        $der = [IO.File]::ReadAllBytes($derPath)
        if ($der.Length -ne 44 -or
            [Convert]::ToHexString($der[0..11]) -cne '302A300506032B6570032100') {
            throw 'ClientReleaseSigningKey must be an Ed25519 private key.'
        }
        $rawKey = [byte[]]::new(32)
        [Array]::Copy($der, 12, $rawKey, 0, 32)
        return [Convert]::ToHexString(
            [Security.Cryptography.SHA256]::HashData($rawKey)
        ).ToLowerInvariant()
    }
    finally {
        if ([IO.Directory]::Exists($temporaryDirectory)) {
            [IO.Directory]::Delete($temporaryDirectory, $true)
        }
    }
}

function Build-AndSignInfraPackage {
    param(
        [Parameter(Mandatory)][string]$OutputDirectory,
        [Parameter(Mandatory)][string]$PrivateKey,
        [Parameter(Mandatory)][string]$Distribution,
        [Parameter(Mandatory)][string]$Repository
    )
    [void][IO.Directory]::CreateDirectory($OutputDirectory)
    $wslRepo = ConvertTo-WslPath -Path $Repository -Distribution $Distribution
    $wslOutput = ConvertTo-WslPath -Path $OutputDirectory -Distribution $Distribution
    $wslKey = ConvertTo-WslPath -Path ([IO.Path]::GetFullPath($PrivateKey)) -Distribution $Distribution
    $buildCommand = 'cd {0} && bash ./scripts/package-linux-infra.sh {1}' -f `
        (ConvertTo-BashLiteral $wslRepo), (ConvertTo-BashLiteral $wslOutput)
    $wsl = Get-Command 'wsl.exe' -ErrorAction Stop
    $buildOutput = & $wsl.Source --distribution $Distribution --exec bash -lc $buildCommand 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "WSL infra package build failed: $($buildOutput | Out-String)"
    }
    $archives = @(Get-ChildItem -LiteralPath $OutputDirectory -File -Filter 'asl-infra-linux-*.tar.gz')
    if ($archives.Count -ne 1) {
        throw "Expected one infra tar.gz after WSL build; found $($archives.Count)."
    }
    $archive = $archives[0].FullName
    $wslArchive = ConvertTo-WslPath -Path $archive -Distribution $Distribution
    $signCommand = 'cd {0} && bash ./scripts/sign-release-artifact.sh {1} {2} ASL-LINUX-INFRA-RELEASE-v1 {3}' -f `
        (ConvertTo-BashLiteral $wslRepo),
        (ConvertTo-BashLiteral $wslKey),
        (ConvertTo-BashLiteral $wslArchive),
        (ConvertTo-BashLiteral $wslOutput)
    $signOutput = & $wsl.Source --distribution $Distribution --exec bash -lc $signCommand 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "WSL infra package signing failed: $($signOutput | Out-String)"
    }
    return $archive
}

function Assert-ClientPackagePrerequisites {
    param([Parameter(Mandatory)][string]$Distribution)

    if (-not $ClientReleaseSigningKey) {
        throw 'A separate Ed25519 ClientReleaseSigningKey is required to build independently verifiable client installers and bootstraps.'
    }
    foreach ($commandName in @('cargo.exe', 'rustc.exe', 'git.exe')) {
        if (-not (Get-Command $commandName -ErrorAction SilentlyContinue)) {
            throw "Configured Windows client packaging requires $commandName on PATH."
        }
    }
    foreach ($variable in @('CARGO_HOME', 'RUSTUP_HOME', 'CARGO_TARGET_DIR')) {
        if (-not (Get-Variable -Name $variable -ValueOnly -ErrorAction SilentlyContinue) -and
            -not [Environment]::GetEnvironmentVariable($variable)) {
            throw "Configured Windows client packaging requires $variable; load scripts/dev-env.ps1 first."
        }
    }
    if (-not (Get-Command 'python3.exe' -ErrorAction SilentlyContinue) -and
        -not (Get-Command 'python.exe' -ErrorAction SilentlyContinue)) {
        throw 'Configured Windows client packaging requires Python 3 on PATH.'
    }
    $python = Get-Command 'python3.exe' -ErrorAction SilentlyContinue
    if (-not $python) { $python = Get-Command 'python.exe' -ErrorAction Stop }
    & $python.Source -c 'import cryptography, PyInstaller' 2>$null
    if ($LASTEXITCODE -ne 0) {
        throw 'Configured Windows bootstrap packaging requires Python cryptography and PyInstaller.'
    }
    $openssl = Get-Command 'openssl.exe' -ErrorAction SilentlyContinue
    if (-not $openssl) {
        throw 'Configured Windows client packaging requires OpenSSL 3 on PATH.'
    }
    $opensslVersion = & $openssl.Source version 2>&1
    if ($LASTEXITCODE -ne 0 -or $opensslVersion -notmatch '\bOpenSSL 3\.') {
        throw 'Configured Windows client packaging requires OpenSSL 3 on PATH.'
    }
    if ($ClientReleaseSigningKey) {
        [void](Get-Ed25519PublicKeySha256 -PrivateKey $ClientReleaseSigningKey)
    }
    if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'package-windows.ps1') -PathType Leaf) -or
        -not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'package-linux-client.sh') -PathType Leaf) -or
        -not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'package-client-bundle.py') -PathType Leaf) -or
        -not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'build-bootstrap.ps1') -PathType Leaf) -or
        -not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'build-bootstrap.sh') -PathType Leaf)) {
        throw 'A Windows or Linux client package build script is missing.'
    }
    if ($LinuxAptDependenciesDirectory -and
        -not (Test-Path -LiteralPath $LinuxAptDependenciesDirectory -PathType Container)) {
        throw "LinuxAptDependenciesDirectory was not found: $LinuxAptDependenciesDirectory"
    }
    $vcRuntimeCandidates = [Collections.Generic.List[string]]::new()
    if ($env:VCToolsRedistDir) {
        $vcRuntimeCandidates.Add(
            (Join-Path $env:VCToolsRedistDir 'x64\Microsoft.VC143.CRT\vcruntime140.dll')
        )
    }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $vswhere -PathType Leaf) {
        $discoveredRuntimes = & $vswhere -latest -products * `
            -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
            -find 'VC\Redist\MSVC\**\x64\Microsoft.VC143.CRT\vcruntime140.dll'
        foreach ($runtime in @($discoveredRuntimes)) {
            if ($runtime) { $vcRuntimeCandidates.Add([string]$runtime) }
        }
    }
    $vcRuntime = $null
    foreach ($candidate in $vcRuntimeCandidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $signature = Get-AuthenticodeSignature -LiteralPath $candidate
            if ($signature.Status -ne 'Valid') {
                throw "The Visual C++ runtime is not Authenticode-valid: $candidate"
            }
            $vcRuntime = $candidate
            break
        }
    }
    if (-not $vcRuntime) {
        throw 'Configured Windows client packaging requires the Authenticode-valid VC143 vcruntime140.dll.'
    }

    $sourceChanges = & git.exe -C $repo status --porcelain --untracked-files=normal
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not establish the source revision for configured client packages.'
    }
    if ($sourceChanges) {
        throw 'Combined deployment builds release clients and requires a clean source checkout. Commit source changes before deployment.'
    }

    $wsl = Get-Command 'wsl.exe' -ErrorAction Stop
    $preflight = 'test -r /etc/os-release && . /etc/os-release && test "$ID" = ubuntu && test "$VERSION_ID" = 22.04 || { echo "Client release packaging requires Ubuntu 22.04 in the selected WSL distribution." >&2; exit 1; }; for tool in cargo rustc python3 git openssl tar gzip sha256sum install strip dpkg-deb; do command -v "$tool" >/dev/null 2>&1 || { echo "Missing WSL build tool: $tool" >&2; exit 1; }; done; python3 -c "import cryptography, PyInstaller" || { echo "Missing WSL Python package: cryptography or PyInstaller" >&2; exit 1; }; openssl version | grep -Eq "^OpenSSL 3\\." || { echo "WSL client packaging requires OpenSSL 3." >&2; exit 1; }'
    $result = & $wsl.Source --distribution $Distribution --exec bash -lc $preflight 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "WSL Ubuntu client package prerequisites are unavailable: $($result | Out-String)"
    }
}

function Sign-ConfiguredClientPackages {
    param(
        [Parameter(Mandatory)][string]$ClientPackageRoot,
        [Parameter(Mandatory)][string]$Distribution,
        [Parameter(Mandatory)][string]$WindowsArchive,
        [Parameter(Mandatory)][string]$LinuxTarArchive,
        [Parameter(Mandatory)][string]$LinuxDebArchive
    )

    if (-not $ClientReleaseSigningKey) {
        return $null
    }
    $keyFingerprint = Get-Ed25519PublicKeySha256 -PrivateKey $ClientReleaseSigningKey
    $windowsStem = [IO.Path]::GetFileNameWithoutExtension($WindowsArchive)
    $windowsManifest = Join-Path (Split-Path -Parent $WindowsArchive) "$windowsStem.manifest.json"
    $windowsSignature = Join-Path (Split-Path -Parent $WindowsArchive) "$windowsStem.manifest.sig"
    $windowsRawKey = Join-Path (Split-Path -Parent $WindowsArchive) "$windowsStem.release-key.ed25519"
    $windowsSha256 = Join-Path (Split-Path -Parent $WindowsArchive) "$windowsStem.sha256"
    $windowsSignatureFiles = @($windowsManifest, $windowsSignature, $windowsRawKey, $windowsSha256)
    $windowsPresent = @($windowsSignatureFiles | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
    if ($windowsPresent.Count -eq 0) {
        $versionOutput = & ([IO.Path]::GetFullPath($AslCore)) --version
        if ($LASTEXITCODE -ne 0) { throw 'Could not read the client version for Windows package signing.' }
        $version = ([string]($versionOutput | Out-String)).Trim()
        & (Join-Path $PSScriptRoot 'sign-windows-package.ps1') `
            -Package $WindowsArchive `
            -Version $version `
            -ReleasePrivateKey $ClientReleaseSigningKey `
            -OutputDirectory (Split-Path -Parent $WindowsArchive) | Out-Null
    }
    elseif ($windowsPresent.Count -ne $windowsSignatureFiles.Count) {
        throw 'Windows client signing output is incomplete; preserve it and use a fresh deployment stage.'
    }
    if ((Get-FileHash -LiteralPath $windowsRawKey -Algorithm SHA256).Hash.ToLowerInvariant() -cne
        $keyFingerprint) {
        throw 'Windows client signature does not use the supplied client release key.'
    }
    & ([IO.Path]::GetFullPath($AslCore)) --verify-update `
        $windowsRawKey $windowsManifest $windowsSignature $WindowsArchive | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw 'The built Windows Core rejected its client package signature.'
    }

    $signatureRoot = Join-Path $ClientPackageRoot 'signatures'
    $linuxArtifacts = @(
        @{ Name = 'linux-tar'; Path = $LinuxTarArchive },
        @{ Name = 'linux-deb'; Path = $LinuxDebArchive }
    )
    $wslRepo = ConvertTo-WslPath -Path $repo -Distribution $Distribution
    $wslKey = ConvertTo-WslPath `
        -Path ([IO.Path]::GetFullPath($ClientReleaseSigningKey)) `
        -Distribution $Distribution
    $wsl = Get-Command 'wsl.exe' -ErrorAction Stop
    foreach ($artifact in $linuxArtifacts) {
        $outputDirectory = Join-Path $signatureRoot $artifact.Name
        [void][IO.Directory]::CreateDirectory($outputDirectory)
        $filename = [IO.Path]::GetFileName($artifact.Path)
        $sidecarStem = Join-Path $outputDirectory $filename
        $signaturePath = "$sidecarStem.sig"
        $publicKeyPemPath = "$sidecarStem.release-key.pem"
        $publicKeyRawPath = "$sidecarStem.release-key.ed25519"
        $checksumPath = "$sidecarStem.sha256"
        $manifestPath = "$sidecarStem.manifest.json"
        $sidecarPaths = @(
            $signaturePath,
            $manifestPath,
            $publicKeyPemPath,
            $publicKeyRawPath,
            $checksumPath
        )
        $presentSidecars = @($sidecarPaths | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
        $wslArtifact = ConvertTo-WslPath -Path $artifact.Path -Distribution $Distribution
        $wslOutputDirectory = ConvertTo-WslPath -Path $outputDirectory -Distribution $Distribution
        if ($presentSidecars.Count -eq 0) {
            $signCommand = 'cd {0} && bash ./scripts/sign-release-artifact.sh {1} {2} ASL-LINUX-CLIENT-RELEASE-v1 {3}' -f `
                (ConvertTo-BashLiteral $wslRepo),
                (ConvertTo-BashLiteral $wslKey),
                (ConvertTo-BashLiteral $wslArtifact),
                (ConvertTo-BashLiteral $wslOutputDirectory)
            $signOutput = & $wsl.Source --distribution $Distribution --exec bash -lc $signCommand 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw "Ubuntu package signing failed for $filename`: $($signOutput | Out-String)"
            }
        }
        elseif ($presentSidecars.Count -ne $sidecarPaths.Count) {
            throw "Ubuntu client signing output is incomplete for $filename; preserve it and use a fresh deployment stage."
        }
        if ((Get-FileHash -LiteralPath $publicKeyRawPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne
            $keyFingerprint) {
            throw "Ubuntu client signature uses a different release key: $filename"
        }
        $wslSignature = ConvertTo-WslPath -Path $signaturePath -Distribution $Distribution
        $wslPublicKeyPem = ConvertTo-WslPath -Path $publicKeyPemPath -Distribution $Distribution
        $wslChecksum = ConvertTo-WslPath -Path $checksumPath -Distribution $Distribution
        $verifyCommand = 'cd {0} && bash ./packaging/linux/verify-release.sh {1} {2} {3} ASL-LINUX-CLIENT-RELEASE-v1 {4} {5}' -f `
            (ConvertTo-BashLiteral $wslRepo),
            (ConvertTo-BashLiteral $wslArtifact),
            (ConvertTo-BashLiteral $wslSignature),
            (ConvertTo-BashLiteral $wslPublicKeyPem),
            (ConvertTo-BashLiteral $wslChecksum),
            (ConvertTo-BashLiteral $keyFingerprint)
        $verifyOutput = & $wsl.Source --distribution $Distribution --exec bash -lc $verifyCommand 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "Ubuntu package signature verification failed for $filename`: $($verifyOutput | Out-String)"
        }
    }
    return $keyFingerprint
}

function Build-ConfiguredClientPackages {
    param(
        [Parameter(Mandatory)][string]$DeploymentStage,
        [Parameter(Mandatory)][string]$Distribution,
        [Parameter(Mandatory)][string]$NetworkId,
        [Parameter(Mandatory)][string]$Seeds,
        [Parameter(Mandatory)][string]$SeedPublicKey,
        [Parameter(Mandatory)][string]$NetworkIdentity,
        [Parameter(Mandatory)][string]$IdentityOnboarding
    )

    $finalClientRoot = Join-Path $DeploymentStage 'client-packages'
    $publishClientRoot = -not (Test-Path -LiteralPath $finalClientRoot -PathType Container)
    $clientRoot = if ($publishClientRoot) {
        Join-Path $DeploymentStage ('.client-packages-build-' + [Guid]::NewGuid().ToString('N'))
    }
    else {
        $finalClientRoot
    }
    $windowsDirectory = Join-Path $clientRoot 'windows'
    $linuxDirectory = Join-Path $clientRoot 'linux'
    [void][IO.Directory]::CreateDirectory($windowsDirectory)
    [void][IO.Directory]::CreateDirectory($linuxDirectory)
    $windowsArchive = Join-Path $windowsDirectory 'asl-client-windows-x86_64.zip'
    if (-not (Test-Path -LiteralPath $windowsArchive -PathType Leaf)) {
        $windowsArguments = @{
            OutputZip = $windowsArchive
            NetworkSeeds = $Seeds
            NetworkSeedPublicKey = $SeedPublicKey
            NetworkSeedNetworkId = $NetworkId
            NetworkIdentityConfiguration = $NetworkIdentity
            IdentityOnboardingConfiguration = $IdentityOnboarding
        }
        & (Join-Path $PSScriptRoot 'package-windows.ps1') @windowsArguments | Out-Host
    }
    . (Join-Path $repo 'packaging\windows\Portable-Layout.ps1')
    $archiveStream = [IO.File]::OpenRead($windowsArchive)
    try {
        Assert-PortablePackageArchive -InputStream $archiveStream
    }
    finally {
        $archiveStream.Dispose()
    }

    $linuxTarArchives = @(
        Get-ChildItem -LiteralPath $linuxDirectory -File -Filter 'asl-client-linux-x86_64-*.tar.gz'
    )
    $linuxDebArchives = @(
        Get-ChildItem -LiteralPath $linuxDirectory -File -Filter 'asl-client_*_amd64.deb'
    )
    $linuxFiles = @(Get-ChildItem -LiteralPath $linuxDirectory -File)
    if ($linuxFiles.Count -eq 0) {
        $wslRepo = ConvertTo-WslPath -Path $repo -Distribution $Distribution
        $wslLinuxDirectory = ConvertTo-WslPath -Path $linuxDirectory -Distribution $Distribution
        $linuxArguments = @(
            '--output-dir', (ConvertTo-BashLiteral $wslLinuxDirectory),
            '--network-seeds', (ConvertTo-BashLiteral (ConvertTo-WslPath -Path $Seeds -Distribution $Distribution)),
            '--network-seed-public-key', (ConvertTo-BashLiteral (ConvertTo-WslPath -Path $SeedPublicKey -Distribution $Distribution)),
            '--network-seed-network-id', (ConvertTo-BashLiteral $NetworkId),
            '--network-identity-config', (ConvertTo-BashLiteral (ConvertTo-WslPath -Path $NetworkIdentity -Distribution $Distribution)),
            '--identity-onboarding-config', (ConvertTo-BashLiteral (ConvertTo-WslPath -Path $IdentityOnboarding -Distribution $Distribution))
        )
        if ($LinuxAptDependenciesDirectory) {
            $wslAptDependencies = ConvertTo-WslPath `
                -Path ([IO.Path]::GetFullPath($LinuxAptDependenciesDirectory)) `
                -Distribution $Distribution
            $linuxArguments += @('--apt-deps-dir', (ConvertTo-BashLiteral $wslAptDependencies))
        }
        $buildCommand = 'cd {0} && bash ./scripts/package-linux-client.sh {1}' -f `
            (ConvertTo-BashLiteral $wslRepo), ($linuxArguments -join ' ')
        $wsl = Get-Command 'wsl.exe' -ErrorAction Stop
        $buildOutput = & $wsl.Source --distribution $Distribution --exec bash -lc $buildCommand 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "Configured Ubuntu client package build failed: $($buildOutput | Out-String)"
        }
        $linuxTarArchives = @(
            Get-ChildItem -LiteralPath $linuxDirectory -File -Filter 'asl-client-linux-x86_64-*.tar.gz'
        )
        $linuxDebArchives = @(
            Get-ChildItem -LiteralPath $linuxDirectory -File -Filter 'asl-client_*_amd64.deb'
        )
    }
    if ($linuxTarArchives.Count -ne 1 -or $linuxDebArchives.Count -ne 1) {
        throw "Expected exactly one x86_64 Ubuntu tar.gz and amd64 .deb under $linuxDirectory."
    }

    $linuxSidecars = @(
        "$($linuxTarArchives[0].FullName).sha256",
        "$($linuxDebArchives[0].FullName).sha256"
    )
    foreach ($path in $linuxSidecars) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Ubuntu client package checksum sidecar is missing: $path"
        }
    }
    $wslRepo = ConvertTo-WslPath -Path $repo -Distribution $Distribution
    $wslLinuxDirectory = ConvertTo-WslPath -Path $linuxDirectory -Distribution $Distribution
    $wslTar = ConvertTo-WslPath -Path $linuxTarArchives[0].FullName -Distribution $Distribution
    $wslDeb = ConvertTo-WslPath -Path $linuxDebArchives[0].FullName -Distribution $Distribution
    $tarSidecar = "$($linuxTarArchives[0].Name).sha256"
    $debSidecar = "$($linuxDebArchives[0].Name).sha256"
    $verifyCommand = 'cd {0} && python3 ./packaging/linux/client/release_archive.py verify {1} && dpkg-deb --info {2} >/dev/null && cd {3} && sha256sum -c {4} && sha256sum -c {5}' -f `
        (ConvertTo-BashLiteral $wslRepo),
        (ConvertTo-BashLiteral $wslTar),
        (ConvertTo-BashLiteral $wslDeb),
        (ConvertTo-BashLiteral $wslLinuxDirectory),
        (ConvertTo-BashLiteral $tarSidecar),
        (ConvertTo-BashLiteral $debSidecar)
    $wsl = Get-Command 'wsl.exe' -ErrorAction Stop
    $verifyOutput = & $wsl.Source --distribution $Distribution --exec bash -lc $verifyCommand 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Configured Ubuntu client package verification failed: $($verifyOutput | Out-String)"
    }

    $clientReleaseKeySha256 = Sign-ConfiguredClientPackages `
        -ClientPackageRoot $clientRoot `
        -Distribution $Distribution `
        -WindowsArchive $windowsArchive `
        -LinuxTarArchive $linuxTarArchives[0].FullName `
        -LinuxDebArchive $linuxDebArchives[0].FullName

    if ($publishClientRoot) {
        [IO.Directory]::Move($clientRoot, $finalClientRoot)
        $clientRoot = $finalClientRoot
        $windowsDirectory = Join-Path $clientRoot 'windows'
        $linuxDirectory = Join-Path $clientRoot 'linux'
        $windowsArchive = Join-Path $windowsDirectory 'asl-client-windows-x86_64.zip'
        $linuxTarArchives = @(
            Get-ChildItem -LiteralPath $linuxDirectory -File -Filter 'asl-client-linux-x86_64-*.tar.gz'
        )
        $linuxDebArchives = @(
            Get-ChildItem -LiteralPath $linuxDirectory -File -Filter 'asl-client_*_amd64.deb'
        )
    }

    $python = Get-Command 'python3.exe' -ErrorAction SilentlyContinue
    if (-not $python) { $python = Get-Command 'python.exe' -ErrorAction Stop }
    $manifestPath = Join-Path $DeploymentStage 'client-packages.json'
    $manifestArguments = @(
        '--root', $DeploymentStage,
        '--network-id', $NetworkId,
        '--windows', $windowsArchive,
        '--linux-tar', $linuxTarArchives[0].FullName,
        '--linux-deb', $linuxDebArchives[0].FullName,
        '--network-seeds', $Seeds,
        '--network-seed-public-key', $SeedPublicKey,
        '--network-settings', (Join-Path (Join-Path $DeploymentStage 'infra') 'network-settings-v1.json'),
        '--network-identity', $NetworkIdentity,
        '--identity-onboarding', $IdentityOnboarding,
        '--output', $manifestPath
    )
    if ($clientReleaseKeySha256) {
        $manifestArguments += @('--client-release-key-sha256', $clientReleaseKeySha256)
    }
    & $python.Source (Join-Path $PSScriptRoot 'client_package_manifest.py') @manifestArguments | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not write the configured client package inventory.'
    }
    return $manifestPath
}

function Build-ConfiguredClientBootstraps {
    param(
        [Parameter(Mandatory)][string]$DeploymentStage,
        [Parameter(Mandatory)][string]$Distribution,
        [Parameter(Mandatory)][string]$ClientManifest
    )

    $clientRoot = Join-Path $DeploymentStage 'client-packages'
    $windowsArchive = Join-Path $clientRoot 'windows/asl-client-windows-x86_64.zip'
    $windowsRawKey = Join-Path $clientRoot 'windows/asl-client-windows-x86_64.release-key.ed25519'
    $linuxArchives = @(
        Get-ChildItem -LiteralPath (Join-Path $clientRoot 'linux') -File `
            -Filter 'asl-client-linux-x86_64-*.tar.gz'
    )
    if ($linuxArchives.Count -ne 1 -or
        -not (Test-Path -LiteralPath $windowsRawKey -PathType Leaf)) {
        throw 'Signed Windows and Ubuntu client artifacts are required before bootstrap packaging.'
    }

    $python = Get-Command 'python3.exe' -ErrorAction SilentlyContinue
    if (-not $python) { $python = Get-Command 'python.exe' -ErrorAction Stop }
    $bundleRoot = Join-Path $clientRoot 'bootstrap/bundles'
    [void][IO.Directory]::CreateDirectory($bundleRoot)
    $windowsBundle = Join-Path $bundleRoot 'windows-client-install-bundle.zip'
    $linuxBundle = Join-Path $bundleRoot 'linux-client-install-bundle.zip'
    foreach ($item in @(
        @{ Platform = 'windows'; Archive = $windowsBundle },
        @{ Platform = 'linux'; Archive = $linuxBundle }
    )) {
        & $python.Source (Join-Path $PSScriptRoot 'package-client-bundle.py') `
            --root $DeploymentStage --output $item.Archive --platform $item.Platform | Out-Host
        if ($LASTEXITCODE -ne 0) {
            throw "Could not create the signed $($item.Platform) client bundle."
        }
    }

    $windowsBootstrapDirectory = Join-Path $clientRoot 'bootstrap/windows'
    $linuxBootstrapDirectory = Join-Path $clientRoot 'bootstrap/linux'
    & (Join-Path $PSScriptRoot 'build-bootstrap.ps1') `
        -OutputDirectory $windowsBootstrapDirectory `
        -ClientBundle $windowsBundle `
        -ClientReleasePublicKey $windowsRawKey `
        -Python $python.Source | Out-Host

    $wslRepo = ConvertTo-WslPath -Path $repo -Distribution $Distribution
    $wslOutput = ConvertTo-WslPath -Path $linuxBootstrapDirectory -Distribution $Distribution
    $wslBundle = ConvertTo-WslPath -Path $linuxBundle -Distribution $Distribution
    $wslKey = ConvertTo-WslPath -Path $windowsRawKey -Distribution $Distribution
    $buildCommand = 'cd {0} && bash ./scripts/build-bootstrap.sh {1} {2} {3}' -f `
        (ConvertTo-BashLiteral $wslRepo),
        (ConvertTo-BashLiteral $wslOutput),
        (ConvertTo-BashLiteral $wslBundle),
        (ConvertTo-BashLiteral $wslKey)
    $wsl = Get-Command 'wsl.exe' -ErrorAction Stop
    $buildOutput = & $wsl.Source --distribution $Distribution --exec bash -lc $buildCommand 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Could not build the Ubuntu self-installing bootstrap: $($buildOutput | Out-String)"
    }

    $windowsBootstrap = Join-Path $windowsBootstrapDirectory 'asl-bootstrap-windows-x86_64.exe'
    $linuxBootstrap = Join-Path $linuxBootstrapDirectory 'asl-bootstrap-linux-x86_64'
    foreach ($path in @($windowsBootstrap, $linuxBootstrap)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Bootstrap build output is missing: $path"
        }
    }
    return [ordered]@{
        windows = @{
            path = [IO.Path]::GetRelativePath($DeploymentStage, $windowsBootstrap).Replace('\', '/')
            sha256 = (Get-FileHash -LiteralPath $windowsBootstrap -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        linux = @{
            path = [IO.Path]::GetRelativePath($DeploymentStage, $linuxBootstrap).Replace('\', '/')
            sha256 = (Get-FileHash -LiteralPath $linuxBootstrap -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        windows_bundle = @{
            path = [IO.Path]::GetRelativePath($DeploymentStage, $windowsBundle).Replace('\', '/')
            sha256 = (Get-FileHash -LiteralPath $windowsBundle -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        linux_bundle = @{
            path = [IO.Path]::GetRelativePath($DeploymentStage, $linuxBundle).Replace('\', '/')
            sha256 = (Get-FileHash -LiteralPath $linuxBundle -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        client_inventory_sha256 = (Get-FileHash -LiteralPath $ClientManifest -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}

$chainProfilePath = if ($ChainProfile) {
    [IO.Path]::GetFullPath($ChainProfile)
}
else {
    [IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\specs\chain-profiles\$Network.json"))
}
if (-not (Test-Path -LiteralPath $chainProfilePath -PathType Leaf)) {
    throw "Chain profile was not found: $chainProfilePath"
}
$chainProfile = [IO.File]::ReadAllText($chainProfilePath) | ConvertFrom-Json
$chainProfileHash = (Get-FileHash -LiteralPath $chainProfilePath -Algorithm SHA256).Hash.ToLowerInvariant()
$outputPath = [IO.Path]::GetFullPath($OutputDirectory)
if ($outputPath.StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Generated deployment assets must stay outside the repository.'
}
$parentPath = Split-Path -Parent $outputPath
if (-not (Test-Path -LiteralPath $parentPath -PathType Container)) {
    throw 'The parent directory of OutputDirectory must already exist.'
}
if (Test-Path -LiteralPath $outputPath) {
    throw "OutputDirectory already exists; refusing to overwrite it: $outputPath"
}
Assert-ClientPackagePrerequisites -Distribution $WslDistribution

if ($ResumeDirectory) {
    $stagePath = [IO.Path]::GetFullPath($ResumeDirectory)
    if ([IO.Path]::GetFullPath((Split-Path -Parent $stagePath)) -ine $parentPath -or
        [IO.Path]::GetFileName($stagePath) -cnotmatch '\A\.asl-network-deploy-[0-9a-f]{32}\z') {
        throw 'ResumeDirectory must be the original staging directory beside OutputDirectory.'
    }
    $statePath = Join-Path $stagePath 'deployment-state.json'
    if (-not (Test-Path -LiteralPath $statePath -PathType Leaf)) {
        throw 'ResumeDirectory does not contain deployment-state.json.'
    }
    $state = [IO.File]::ReadAllText($statePath) | ConvertFrom-Json -AsHashtable
    if (-not $InfraPackage) {
        $InfraPackage = [string]$state.infra_package_path
    }
    if (-not $PinnedInfraReleaseKeySha256) {
        $PinnedInfraReleaseKeySha256 = [string]$state.pinned_infra_key_sha256
    }
}
else {
    $stagePath = Join-Path $parentPath ('.asl-network-deploy-' + [Guid]::NewGuid().ToString('N'))
    if (Test-Path -LiteralPath $stagePath) {
        throw "Deployment staging directory already exists: $stagePath"
    }
    [void][IO.Directory]::CreateDirectory($stagePath)
    if (-not $InfraPackage) {
        $packageBuildDirectory = Join-Path $stagePath 'infra-package'
        $InfraPackage = Build-AndSignInfraPackage `
            -OutputDirectory $packageBuildDirectory `
            -PrivateKey $InfraReleaseSigningKey `
            -Distribution $WslDistribution `
            -Repository $repo
    }
}

$InfraPackage = [IO.Path]::GetFullPath($InfraPackage)
if (-not (Test-Path -LiteralPath $InfraPackage -PathType Leaf)) {
    throw "Infra package was not found: $InfraPackage"
}
$infraSignaturePath = "$InfraPackage.sig"
$infraPublicKeyPath = "$InfraPackage.release-key.pem"
$infraRawPublicKeyPath = "$InfraPackage.release-key.ed25519"
$infraChecksumPath = "$InfraPackage.sha256"
foreach ($path in @($infraSignaturePath, $infraPublicKeyPath, $infraRawPublicKeyPath, $infraChecksumPath)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Signed infra package sidecar is missing: $path"
    }
}
$actualInfraKeySha256 = (Get-FileHash -LiteralPath $infraRawPublicKeyPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($PinnedInfraReleaseKeySha256) {
    if ($PinnedInfraReleaseKeySha256.ToLowerInvariant() -cne $actualInfraKeySha256) {
        throw 'Infra release-key fingerprint does not match the supplied package key.'
    }
}
elseif ($InfraReleaseSigningKey) {
    $PinnedInfraReleaseKeySha256 = $actualInfraKeySha256
}
else {
    throw 'A prebuilt InfraPackage requires an independently pinned InfraReleaseKeySha256.'
}
$PinnedInfraReleaseKeySha256 = $PinnedInfraReleaseKeySha256.ToLowerInvariant()
$packageHash = (Get-FileHash -LiteralPath $InfraPackage -Algorithm SHA256).Hash.ToLowerInvariant()
$manifestHash = (Get-FileHash -LiteralPath $NodeManifest -Algorithm SHA256).Hash.ToLowerInvariant()

$statePath = Join-Path $stagePath 'deployment-state.json'
if ($ResumeDirectory) {
    if ($state.version -ne 1 -or
        $state.node_manifest_sha256 -cne $manifestHash -or
        $state.infra_package_sha256 -cne $packageHash -or
        $state.pinned_infra_key_sha256 -cne $PinnedInfraReleaseKeySha256 -or
        $state.chain_profile_sha256 -cne $chainProfileHash) {
        throw 'Resume inputs do not match the original infra package, node manifest, release-key pin, and chain profile.'
    }
}
else {
    $state = [ordered]@{
        version = 1
        chain_profile_id = $chainProfile.profile_id
        chain_profile_sha256 = $chainProfileHash
        node_manifest_sha256 = $manifestHash
        infra_package_path = $InfraPackage
        infra_package_sha256 = $packageHash
        pinned_infra_key_sha256 = $PinnedInfraReleaseKeySha256
    }
    [IO.File]::WriteAllText(
        $statePath,
        (($state | ConvertTo-Json -Depth 8) + "`n"),
        [Text.UTF8Encoding]::new($false)
    )
}
$chainOutputPath = Join-Path $stagePath 'chain'
$chainPendingPath = "$chainOutputPath.pending.json"
$chainAlreadyDone = Test-Path -LiteralPath (Join-Path $chainOutputPath 'deployment-result.json') -PathType Leaf
$chainCanResume = Test-Path -LiteralPath $chainPendingPath -PathType Leaf
if (-not $Broadcast -and -not $chainCanResume -and -not $chainAlreadyDone) {
    throw 'A new registry transaction spends the selected network native asset. Add -Broadcast to authorize it.'
}
if (-not $Account -and -not $chainCanResume -and -not $chainAlreadyDone) {
    throw 'A Foundry account alias is required for a new registry deployment.'
}

try {
    $infraOutput = Join-Path $stagePath 'infra'
    if (-not (Test-Path -LiteralPath (Join-Path $infraOutput 'network-seeds.json') -PathType Leaf)) {
        $infraResume = Get-ChildItem -LiteralPath $stagePath -Directory -Filter '.asl-infra-deploy-*' |
            Select-Object -First 1
        $infraArguments = @{
            NodeManifest = $NodeManifest
            SshPrivateKey = $SshPrivateKey
            InfraPackage = $InfraPackage
            PinnedInfraReleaseKeySha256 = $PinnedInfraReleaseKeySha256
            SeedSigningKey = $SeedSigningKey
            OutputDirectory = $infraOutput
        }
        if ($infraResume) { $infraArguments.ResumeDirectory = $infraResume.FullName }
        & (Join-Path $PSScriptRoot 'deploy-asl-infra.ps1') @infraArguments
    }

    $chainOutput = $chainOutputPath
    if (-not (Test-Path -LiteralPath (Join-Path $chainOutput 'deployment-result.json') -PathType Leaf)) {
        $pendingPath = "$chainOutput.pending.json"
        $chainArguments = @{
            ChainProfile = $chainProfilePath
            AslCore = $AslCore
            OutputDirectory = $chainOutput
            FinalityTimeoutSeconds = $FinalityTimeoutSeconds
            PollSeconds = $PollSeconds
        }
        if ($Account) { $chainArguments.Account = $Account }
        if ($Keystore) { $chainArguments.Keystore = $Keystore }
        if ($BeaconApiUrls.Count -gt 0) { $chainArguments.BeaconApiUrls = $BeaconApiUrls }
        if ($ExecutionRpcUrls.Count -gt 0) { $chainArguments.ExecutionRpcUrls = $ExecutionRpcUrls }
        if ($IdentityOnboardingTemplate) {
            $chainArguments.IdentityOnboardingTemplate = $IdentityOnboardingTemplate
        }
        if ($SubmissionMode) { $chainArguments.SubmissionMode = $SubmissionMode }
        if ($SponsorUrl.Count -gt 0) { $chainArguments.SponsorUrl = $SponsorUrl }
        if ($SelfPaySigner) { $chainArguments.SelfPaySigner = $SelfPaySigner }
        if (Test-Path -LiteralPath $pendingPath -PathType Leaf) {
            $chainArguments.ResumeFrom = $pendingPath
        }
        else {
            $chainArguments.Broadcast = $true
        }
        & (Join-Path $PSScriptRoot 'deploy-and-compose-chain-identity.ps1') @chainArguments
    }

    $payloadPath = Join-Path $infraOutput 'network-seeds.payload.json'
    $chainResultPath = Join-Path $chainOutput 'deployment-result.json'
    $chainResult = [IO.File]::ReadAllText($chainResultPath) | ConvertFrom-Json
    $seedPayload = [IO.File]::ReadAllText($payloadPath) | ConvertFrom-Json
    $seedKeyPath = Join-Path $infraOutput 'network-seeds.public-key.hex'
    $rawSeedKey = ([IO.File]::ReadAllText($seedKeyPath)).Trim().Replace('0x', '')
    $seedKeyHash = [Convert]::ToHexString(
        [Security.Cryptography.SHA256]::HashData([Convert]::FromHexString($rawSeedKey))
    ).ToLowerInvariant()
    $clientManifestPath = Build-ConfiguredClientPackages `
        -DeploymentStage $stagePath `
        -Distribution $WslDistribution `
        -NetworkId ([string]$seedPayload.network_id) `
        -Seeds (Join-Path $infraOutput 'network-seeds.json') `
        -SeedPublicKey $seedKeyPath `
        -NetworkIdentity (Join-Path $chainOutput 'network-identity-v1.json') `
        -IdentityOnboarding (Join-Path $chainOutput 'identity-onboarding-v1.json')
    $bootstrapAssets = Build-ConfiguredClientBootstraps `
        -DeploymentStage $stagePath `
        -Distribution $WslDistribution `
        -ClientManifest $clientManifestPath
    $clientManifest = [IO.File]::ReadAllText($clientManifestPath) | ConvertFrom-Json
    $summary = [ordered]@{
        version = 1
        network_id = $seedPayload.network_id
        chain_profile = $chainResult.profile_id
        chain_id = $chainResult.chain_id
        registry_address = $chainResult.registry_address
        deployment_transaction_hash = $chainResult.deployment_transaction_hash
        runtime_code_hash = $chainResult.runtime_code_hash
        infra_package_sha256 = (Get-FileHash -LiteralPath $InfraPackage -Algorithm SHA256).Hash.ToLowerInvariant()
        infra_release_key_sha256 = $PinnedInfraReleaseKeySha256.ToLowerInvariant()
        seed_public_key_sha256 = $seedKeyHash
        client_release_key_sha256 = $clientManifest.client_release_key_sha256
        infra_assets = 'infra'
        chain_assets = 'chain'
        client_packages = [IO.Path]::GetFileName($clientManifestPath)
        client_packages_sha256 = (Get-FileHash -LiteralPath $clientManifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
        client_bootstraps = $bootstrapAssets
    }
    [IO.File]::WriteAllText(
        (Join-Path $stagePath 'deployment-summary.json'),
        (($summary | ConvertTo-Json -Depth 8) + "`n"),
        [Text.UTF8Encoding]::new($false)
    )
    [IO.Directory]::Move($stagePath, $outputPath)
    Write-Output "ASL network deployment completed: $outputPath"
}
catch {
    Write-Error ("ASL network deployment did not complete. Preserve staging at {0}; a chain transaction may already have been broadcast. {1}" -f $stagePath, $_.Exception.Message)
    throw
}
