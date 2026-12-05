#requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$NodeManifest,
    [Parameter(Mandatory)][string]$SshPrivateKey,
    [Parameter(Mandatory)][string]$InfraPackage,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$PinnedInfraReleaseKeySha256,
    [Parameter(Mandatory)][string]$SeedSigningKey,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$ResumeDirectory
)

$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$repoPrefix = $repo.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar

foreach ($path in @($NodeManifest, $SshPrivateKey, $InfraPackage, $SeedSigningKey)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Required deployment input was not found: $path"
    }
}
foreach ($path in @($SshPrivateKey, $SeedSigningKey)) {
    $resolved = [IO.Path]::GetFullPath($path)
    if ($resolved.StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'SSH and seed-signing private keys must stay outside the repository.'
    }
}

$packagePath = [IO.Path]::GetFullPath($InfraPackage)
$packageName = [IO.Path]::GetFileName($packagePath)
if ($packageName -cnotmatch '\A[A-Za-z0-9._+-]+\.tar\.gz\z') {
    throw 'InfraPackage must have a portable .tar.gz filename.'
}
$signaturePath = "$packagePath.sig"
$publicKeyPath = "$packagePath.release-key.pem"
$checksumPath = "$packagePath.sha256"
foreach ($path in @($signaturePath, $publicKeyPath, $checksumPath)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Signed infrastructure package sidecar is missing: $path"
    }
}

$python = Get-Command 'python3.exe' -ErrorAction SilentlyContinue
if (-not $python) { $python = Get-Command 'python.exe' -ErrorAction SilentlyContinue }
if (-not $python) { throw 'Python 3 is required to validate the public infra-node manifest.' }
$ssh = Get-Command 'ssh.exe' -ErrorAction Stop
$scp = Get-Command 'scp.exe' -ErrorAction Stop
$sshKeyscan = Get-Command 'ssh-keyscan.exe' -ErrorAction Stop
$sshKeygen = Get-Command 'ssh-keygen.exe' -ErrorAction Stop

$outputPath = [IO.Path]::GetFullPath($OutputDirectory)
if ($outputPath.StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Generated public network assets must be written outside the repository.'
}
$parentPath = Split-Path -Parent $outputPath
if (-not (Test-Path -LiteralPath $parentPath -PathType Container)) {
    throw 'The parent directory of OutputDirectory must already exist.'
}
if (Test-Path -LiteralPath $outputPath) {
    throw "OutputDirectory already exists; refusing to overwrite it: $outputPath"
}

$packageHash = (Get-FileHash -LiteralPath $packagePath -Algorithm SHA256).Hash.ToLowerInvariant()
$manifestHash = (Get-FileHash -LiteralPath $NodeManifest -Algorithm SHA256).Hash.ToLowerInvariant()
$pinnedKeyHash = $PinnedInfraReleaseKeySha256.ToLowerInvariant()
$runId = [Guid]::NewGuid().ToString('N')
if ($ResumeDirectory) {
    $stagePath = [IO.Path]::GetFullPath($ResumeDirectory)
    if (-not (Test-Path -LiteralPath $stagePath -PathType Container)) {
        throw "ResumeDirectory was not found: $stagePath"
    }
    if ([IO.Path]::GetFullPath((Split-Path -Parent $stagePath)) -ine $parentPath -or
        [IO.Path]::GetFileName($stagePath) -cnotmatch '\A\.asl-infra-deploy-([0-9a-f]{32})\z') {
        throw 'ResumeDirectory must be the original staging folder beside OutputDirectory.'
    }
    $runId = [IO.Path]::GetFileName($stagePath).Substring('.asl-infra-deploy-'.Length)
    $statePath = Join-Path $stagePath 'deployment-state.json'
    if (-not (Test-Path -LiteralPath $statePath -PathType Leaf)) {
        throw 'ResumeDirectory does not contain deployment-state.json.'
    }
    $state = [IO.File]::ReadAllText($statePath) | ConvertFrom-Json -AsHashtable
    if ($state.version -ne 1 -or $state.run_id -cne $runId -or
        $state.node_manifest_sha256 -cne $manifestHash -or
        $state.infra_package_sha256 -cne $packageHash -or
        $state.pinned_release_key_sha256 -cne $pinnedKeyHash) {
        throw 'Resume inputs do not match the original node manifest, signed package, and pinned key.'
    }
}
else {
    $stagePath = Join-Path $parentPath ".asl-infra-deploy-$runId"
    if (Test-Path -LiteralPath $stagePath) {
        throw "Deployment staging path already exists: $stagePath"
    }
    [void][IO.Directory]::CreateDirectory($stagePath)
}

try {
    $planPath = Join-Path $stagePath 'deployment-plan.json'
    $peerIdsPath = Join-Path $stagePath 'infra-peer-ids.json'
    $statePath = Join-Path $stagePath 'deployment-state.json'
    if (-not $ResumeDirectory) {
        $planDirectory = Join-Path $stagePath 'plan'
        & $python.Source (Join-Path $PSScriptRoot 'infra_deployment.py') plan `
            --manifest ([IO.Path]::GetFullPath($NodeManifest)) `
            --output-directory $planDirectory | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Infra deployment manifest validation failed.' }
        [IO.File]::Copy(
            (Join-Path $planDirectory 'deployment-plan.json'),
            $planPath
        )
        [IO.File]::Copy(
            [IO.Path]::GetFullPath($NodeManifest),
            (Join-Path $stagePath 'infra-node-manifest.json')
        )
        $state = [ordered]@{
            version = 1
            run_id = $runId
            network_id = (Get-Content -LiteralPath $planPath -Raw | ConvertFrom-Json).network_id
            infra_package_sha256 = $packageHash
            node_manifest_sha256 = $manifestHash
            pinned_release_key_sha256 = $pinnedKeyHash
            peer_ids = [ordered]@{}
        }
        [IO.File]::WriteAllText(
            $statePath,
            (($state | ConvertTo-Json -Depth 16) + "`n"),
            [Text.UTF8Encoding]::new($false)
        )
        [IO.File]::WriteAllText(
            $peerIdsPath,
            '{"peer_ids":[]}' + "`n",
            [Text.UTF8Encoding]::new($false)
        )
    }
    else {
        if (-not (Test-Path -LiteralPath $planPath -PathType Leaf)) {
            throw 'ResumeDirectory is missing deployment-plan.json.'
        }
    }

    $plan = [IO.File]::ReadAllText($planPath) | ConvertFrom-Json -AsHashtable
    $peerIds = [IO.File]::ReadAllText($peerIdsPath) | ConvertFrom-Json -AsHashtable
    $peerByOperator = @{}
    for ($index = 0; $index -lt $peerIds.peer_ids.Count; $index++) {
        $node = $plan.nodes[$index]
        $peerByOperator[[string]$node.operator_id] = [string]$peerIds.peer_ids[$index]
    }

    $knownHostsPath = Join-Path $stagePath 'verified_known_hosts'
    $knownHostLines = [Collections.Generic.List[string]]::new()
    for ($index = 0; $index -lt $plan.nodes.Count; $index++) {
        $node = $plan.nodes[$index]
        $scanHost = [string]$node.ssh_host
        $scanOutput = & $sshKeyscan.Source -p ([string]$node.ssh_port) -t ed25519 $scanHost 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $scanOutput) {
            throw "Could not read an SSH Ed25519 host key for operator $($node.operator_id)."
        }
        $expectedFingerprint = [string]$node.ssh_host_key_sha256
        $matchedKey = $false
        $lineNumber = 0
        foreach ($line in $scanOutput) {
            if (-not $line -or $line.StartsWith('#')) { continue }
            $fingerprintFile = Join-Path $stagePath ("ssh-keyscan-{0:D2}-{1:D2}.txt" -f ($index + 1), (++$lineNumber))
            [IO.File]::WriteAllText($fingerprintFile, "$line`n", [Text.Encoding]::ASCII)
            $fingerprintOutput = & $sshKeygen.Source -lf $fingerprintFile -E sha256 2>$null
            if ($LASTEXITCODE -ne 0) { continue }
            $match = [regex]::Match(($fingerprintOutput | Out-String), 'SHA256:[A-Za-z0-9+/]{43}')
            if ($match.Success -and $match.Value -ceq $expectedFingerprint) {
                $knownHostLines.Add($line)
                $matchedKey = $true
            }
        }
        if (-not $matchedKey) {
            throw "SSH host-key fingerprint mismatch for operator $($node.operator_id). Obtain and independently confirm the expected host fingerprint."
        }
    }
    [IO.File]::WriteAllLines($knownHostsPath, $knownHostLines, [Text.Encoding]::ASCII)

    $remoteDirectory = "/tmp/asl-infra-deploy-$runId"
    $signatureName = "$packageName.sig"
    $publicKeyName = "$packageName.release-key.pem"
    $checksumName = "$packageName.sha256"
    $localVerifiers = @(
        'packaging\linux\verify-offline-release.sh',
        'packaging\linux\verify-release.sh',
        'packaging\linux\release_archive.py'
    )
    $verifierPaths = foreach ($relative in $localVerifiers) {
        Join-Path $repo $relative
    }

    for ($index = 0; $index -lt $plan.nodes.Count; $index++) {
        $node = $plan.nodes[$index]
        $operatorId = [string]$node.operator_id
        if ($peerByOperator.ContainsKey($operatorId)) {
            Write-Output "Reusing deployed node $operatorId ($($peerByOperator[$operatorId]))."
            continue
        }
        $sshHost = [string]$node.ssh_host
        if ($sshHost.Contains(':')) { $sshHost = "[$sshHost]" }
        $target = '{0}@{1}' -f $node.ssh_user, $sshHost
        $sshBase = @(
            '-i', [IO.Path]::GetFullPath($SshPrivateKey),
            '-p', [string]$node.ssh_port,
            '-o', 'BatchMode=yes',
            '-o', 'ConnectTimeout=15',
            '-o', 'StrictHostKeyChecking=yes',
            '-o', "UserKnownHostsFile=$knownHostsPath",
            '-o', 'GlobalKnownHostsFile=NUL',
            '-o', 'HostKeyAlgorithms=ssh-ed25519'
        )

        $preflight = 'set -e; command -v bash >/dev/null; command -v python3 >/dev/null; command -v openssl >/dev/null; command -v tar >/dev/null; command -v systemctl >/dev/null; sudo -n true'
        $preflightOutput = & $ssh.Source @sshBase $target $preflight 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "SSH preflight failed for operator $operatorId`: $($preflightOutput | Out-String)"
        }

        $mkdirCommand = "mkdir -m 700 -p '$remoteDirectory'"
        $mkdirOutput = & $ssh.Source @sshBase $target $mkdirCommand 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "Could not create remote staging directory for $operatorId`: $($mkdirOutput | Out-String)"
        }

        $configName = 'infra-node-{0:D2}.toml' -f ($index + 1)
        $configFile = Join-Path (Join-Path $stagePath 'plan') $configName
        if (-not (Test-Path -LiteralPath $configFile -PathType Leaf)) {
            throw "Infra configuration was not generated for operator $operatorId."
        }
        $filesToCopy = @(
            @{ Local = $packagePath; Name = $packageName },
            @{ Local = $signaturePath; Name = $signatureName },
            @{ Local = $publicKeyPath; Name = $publicKeyName },
            @{ Local = $checksumPath; Name = $checksumName },
            @{ Local = $verifierPaths[0]; Name = 'verify-offline-release.sh' },
            @{ Local = $verifierPaths[1]; Name = 'verify-release.sh' },
            @{ Local = $verifierPaths[2]; Name = 'release_archive.py' },
            @{ Local = $configFile; Name = 'infra-node.toml' }
        )
        foreach ($file in $filesToCopy) {
            $remotePath = '{0}:{1}/{2}' -f $target, $remoteDirectory, $file.Name
            $copyOutput = & $scp.Source `
                -i ([IO.Path]::GetFullPath($SshPrivateKey)) `
                -P ([string]$node.ssh_port) `
                -o 'BatchMode=yes' `
                -o 'StrictHostKeyChecking=yes' `
                -o "UserKnownHostsFile=$knownHostsPath" `
                -o 'GlobalKnownHostsFile=NUL' `
                -o 'HostKeyAlgorithms=ssh-ed25519' `
                ([IO.Path]::GetFullPath($file.Local)) `
                $remotePath 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw "SCP failed for operator $operatorId ($($file.Name)): $($copyOutput | Out-String)"
            }
        }

        $remoteCommand = @'
set -euo pipefail
cd '__REMOTE_DIR__'
bash ./verify-offline-release.sh '__PACKAGE__' '__SIGNATURE__' '__PUBLIC_KEY__' '__CHECKSUM__' '__PINNED_KEY__'
marker=/etc/asl-infra/.asl-deploy-run-id
if [ -e /usr/local/bin/asl-infra ] || [ -e /etc/systemd/system/asl-infra.service ]; then
  if [ ! -f "$marker" ] || [ "$(cat "$marker")" != '__RUN_ID__' ]; then
    echo 'ASL infrastructure already exists outside this resumable deployment; refusing overwrite.' >&2
    exit 24
  fi
else
  mkdir -p ./unpacked
  package_root="$(find ./unpacked -mindepth 1 -maxdepth 1 -type d -name 'asl-infra-linux-*' -print -quit)"
  if [ -z "$package_root" ]; then
    package_root="$(python3 ./release_archive.py extract '__PACKAGE__' ./unpacked)"
  fi
  sudo -n bash "$package_root/install.sh"
  printf '%s\n' '__RUN_ID__' | sudo -n install -o root -g asl-infra -m 0640 /dev/stdin "$marker"
fi
sudo -n install -o root -g asl-infra -m 0640 ./infra-node.toml /etc/asl-infra/infra.toml
if command -v ufw >/dev/null 2>&1 && sudo -n ufw status 2>/dev/null | grep -q 'Status: active'; then
  sudo -n ufw allow __TCP_PORT__/tcp
  sudo -n ufw allow __QUIC_PORT__/udp
fi
sudo -n systemctl enable --now asl-infra
sudo -n systemctl restart asl-infra
sudo -n systemctl is-active --quiet asl-infra
sudo -n ss -H -ltn 'sport = :__TCP_PORT__' | grep -q .
sudo -n ss -H -lun 'sport = :__QUIC_PORT__' | grep -q .
peer_id="$(sudo -n journalctl -u asl-infra -b --no-pager | sed -n 's/.*ASL relay PeerId: \(12D3KooW[A-Za-z0-9]*\).*/\1/p' | tail -n 1)"
test -n "$peer_id"
printf 'ASL_DEPLOY_PEER_ID=%s\n' "$peer_id"
'@
        $remoteCommand = $remoteCommand.
            Replace('__REMOTE_DIR__', $remoteDirectory).
            Replace('__PACKAGE__', $packageName).
            Replace('__SIGNATURE__', $signatureName).
            Replace('__PUBLIC_KEY__', $publicKeyName).
            Replace('__CHECKSUM__', $checksumName).
            Replace('__PINNED_KEY__', $PinnedInfraReleaseKeySha256.ToLowerInvariant()).
            Replace('__RUN_ID__', $runId).
            Replace('__TCP_PORT__', [string]$node.tcp_port).
            Replace('__QUIC_PORT__', [string]$node.quic_port)
        $remoteOutput = & $ssh.Source @sshBase $target $remoteCommand 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "Remote deployment failed for operator $operatorId`: $($remoteOutput | Out-String)"
        }
        $peerMatch = [regex]::Match(
            ($remoteOutput | Out-String),
            'ASL_DEPLOY_PEER_ID=([1-9A-HJ-NP-Za-km-z]+)'
        )
        if (-not $peerMatch.Success) {
            $peerMatch = [regex]::Match(
                ($remoteOutput | Out-String),
                'ASL relay PeerId:\s*([1-9A-HJ-NP-Za-km-z]+)'
            )
        }
        if (-not $peerMatch.Success) {
            throw "Could not capture the ASL PeerId from operator $operatorId."
        }
        $peerByOperator[$operatorId] = $peerMatch.Groups[1].Value
        $orderedPeerIds = foreach ($plannedNode in $plan.nodes) {
            if ($peerByOperator.ContainsKey([string]$plannedNode.operator_id)) {
                $peerByOperator[[string]$plannedNode.operator_id]
            }
        }
        [IO.File]::WriteAllText(
            $peerIdsPath,
            (([ordered]@{ peer_ids = @($orderedPeerIds) } | ConvertTo-Json -Depth 4) + "`n"),
            [Text.UTF8Encoding]::new($false)
        )
        Write-Output "Deployed $operatorId with PeerId $($peerByOperator[$operatorId])."
    }

    foreach ($source in $plan.nodes) {
        $sshHost = [string]$source.ssh_host
        if ($sshHost.Contains(':')) { $sshHost = "[$sshHost]" }
        $target = '{0}@{1}' -f $source.ssh_user, $sshHost
        $sshBase = @(
            '-i', [IO.Path]::GetFullPath($SshPrivateKey),
            '-p', [string]$source.ssh_port,
            '-o', 'BatchMode=yes',
            '-o', 'ConnectTimeout=15',
            '-o', 'StrictHostKeyChecking=yes',
            '-o', "UserKnownHostsFile=$knownHostsPath",
            '-o', 'GlobalKnownHostsFile=NUL',
            '-o', 'HostKeyAlgorithms=ssh-ed25519'
        )
        foreach ($destination in $plan.nodes) {
            if ($source.operator_id -ceq $destination.operator_id) { continue }
            $pythonProbe = "import socket; socket.create_connection(('$($destination.external_ip)',$($destination.tcp_port)),timeout=6).close()"
            $probeCommand = "python3 -c `"$pythonProbe`""
            $probeOutput = & $ssh.Source @sshBase $target $probeCommand 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw "Inter-node TCP reachability failed from $($source.operator_id) to $($destination.operator_id). Check the infra listener and cloud security-group ingress on TCP $($destination.tcp_port)."
            }
        }
    }

    $nodesOutput = Join-Path $stagePath 'infra-nodes.json'
    if (-not (Test-Path -LiteralPath $nodesOutput -PathType Leaf)) {
        & $python.Source (Join-Path $PSScriptRoot 'infra_deployment.py') seed-nodes `
            --plan $planPath `
            --peer-ids $peerIdsPath `
            --output $nodesOutput
        if ($LASTEXITCODE -ne 0) { throw 'Could not bind deployed PeerIds to public infra addresses.' }
    }

    $networkId = [string]$plan.network_id
    $payloadPath = Join-Path $stagePath 'network-seeds.payload.json'
    $seedsPath = Join-Path $stagePath 'network-seeds.json'
    $seedPublicKeyPath = Join-Path $stagePath 'network-seeds.public-key.hex'
    $settingsPath = Join-Path $stagePath 'network-settings-v1.json'
    $seedScript = Join-Path $PSScriptRoot 'network-seeds.py'
    if (-not (Test-Path -LiteralPath $payloadPath -PathType Leaf)) {
        & $python.Source $seedScript prepare-payload `
            --nodes-file $nodesOutput `
            --network-id $networkId `
            --output $payloadPath
        if ($LASTEXITCODE -ne 0) { throw 'Could not prepare the seed payload from deployed nodes.' }
    }
    $hasSeeds = Test-Path -LiteralPath $seedsPath -PathType Leaf
    $hasPublicSeedKey = Test-Path -LiteralPath $seedPublicKeyPath -PathType Leaf
    if ($hasSeeds -ne $hasPublicSeedKey) {
        throw 'Resume staging has only one signed-seed output; preserve it for diagnosis and use a clean deployment output.'
    }
    if (-not $hasSeeds) {
        & $python.Source $seedScript sign `
            --payload $payloadPath `
            --private-key ([IO.Path]::GetFullPath($SeedSigningKey)) `
            --output $seedsPath `
            --public-key-output $seedPublicKeyPath
        if ($LASTEXITCODE -ne 0) { throw 'Could not sign the deployed network seed set.' }
    }
    & $python.Source $seedScript verify `
        --seeds $seedsPath `
        --public-key-file $seedPublicKeyPath `
        --network-id $networkId
    if ($LASTEXITCODE -ne 0) { throw 'Signed seed set did not pass the release verifier.' }
    if (-not (Test-Path -LiteralPath $settingsPath -PathType Leaf)) {
        & $python.Source $seedScript render-settings `
            --seeds $seedsPath `
            --public-key-file $seedPublicKeyPath `
            --network-id $networkId `
            --output $settingsPath
        if ($LASTEXITCODE -ne 0) { throw 'Could not render client network settings.' }
    }

    [IO.Directory]::Move($stagePath, $outputPath)
    Write-Output "Signed public network assets are ready: $outputPath"
}
catch {
    Write-Error ("Infra deployment did not complete. Staging and resumable PeerId records were preserved at {0}. {1}" -f $stagePath, $_.Exception.Message)
    throw
}
