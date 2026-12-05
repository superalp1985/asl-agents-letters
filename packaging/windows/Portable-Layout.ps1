function Assert-PortablePath {
    param([string]$Path, [switch]$Directory)

    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer -ne [bool]$Directory) {
        throw "Unexpected file type: $Path"
    }
    while ($null -ne $item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Reparse points are not supported in the portable layout: $Path"
        }
        $item = if ($item -is [IO.DirectoryInfo]) { $item.Parent } else { $item.Directory }
    }
}

function Get-PortablePointerRecord {
    param([string]$Root)

    Assert-PortablePath $Root -Directory
    $pointer = Join-Path $Root 'active-release.txt'
    Assert-PortablePath $pointer
    if ((Get-Item -LiteralPath $pointer).Length -gt 256) {
        throw 'Invalid release pointer.'
    }
    $bytes = [IO.File]::ReadAllBytes($pointer)
    if (@($bytes | Where-Object { $_ -gt 127 }).Count) {
        throw 'Invalid release pointer.'
    }
    $record = [Text.Encoding]::ASCII.GetString($bytes)
    if ($record -cne 'base' -and $record -cnotmatch '\A(release-[0-9a-f]{32})\n([0-9A-Za-z.+-]+)\z') {
        throw 'Invalid release pointer.'
    }
    return $record
}

function Resolve-PortableReleaseRecord {
    param([string]$Root, [string]$Record)

    if ($record -ceq 'base') {
        return [PSCustomObject]@{ Directory = $Root; Version = $null; Record = $Record }
    }
    if ($Record -cnotmatch '\A(release-[0-9a-f]{32})\n([0-9A-Za-z.+-]+)\z') {
        throw 'Invalid release pointer.'
    }
    $directory = Join-Path $Root $Matches[1]
    $version = $Matches[2]
    Assert-PortablePath $directory -Directory
    return [PSCustomObject]@{ Directory = $directory; Version = $version; Record = $Record }
}

function Get-PortableRelease {
    param([string]$Root)

    $record = Get-PortablePointerRecord $Root
    return Resolve-PortableReleaseRecord -Root $Root -Record $record
}

function Assert-PortableRoot {
    param([string]$Root)

    if ($Root -notmatch '^[A-Za-z]:[\\/]') { throw 'Use a local NTFS installation directory.' }
    $volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($Root))
    if ($volume.DriveType -ne [IO.DriveType]::Fixed -or $volume.DriveFormat -ne 'NTFS') {
        throw 'Use a local fixed NTFS installation directory.'
    }
    Assert-PortablePath $Root -Directory
}

function Get-PortablePackageMembers {
    param(
        [switch]$IncludeNetworkSeeds,
        [switch]$IncludeIdentityConfigs
    )

    $members = @(
        'asl.exe', 'asl-core.exe', 'asl-net.exe', 'asl-worker.exe', 'asl-extractor.exe', 'asl-ui.exe',
        'vcruntime140.dll',
        'Start-ASL.ps1', 'Set-ASLLogin.ps1', 'Update-ASL.ps1', 'Rollback-ASL.ps1', 'Portable-Layout.ps1',
        'LICENSE', 'README.md', 'FIRST-CONTACT.md', 'AGENT-OPERATIONS.md',
        'THIRD-PARTY.txt', 'sbom.cdx.json', 'SHA256SUMS.txt',
        'MPL-SOURCES.zip', 'active-release.txt', 'package-layout.txt'
    )
    if ($IncludeNetworkSeeds) {
        $members += @(
            'assets/network-seeds.json',
            'assets/network-seeds.public-key.hex',
            'assets/network-settings-v1.json'
        )
    }
    if ($IncludeIdentityConfigs) {
        $members += @(
            'assets/network-identity-v1.json',
            'assets/identity-onboarding-v1.json'
        )
    }
    return $members
}

function Get-PortableLayoutVersion { 'asl-windows-layout-v5' }

function Assert-PortableLayoutVersion {
    param([string]$Root)

    $marker = Join-Path $Root 'package-layout.txt'
    Assert-PortablePath $marker
    $version = Get-PortableLayoutVersion
    if ((Get-Item -LiteralPath $marker).Length -ne $version.Length -or
        [IO.File]::ReadAllText($marker) -cne $version) {
        throw 'Incompatible portable package layout.'
    }
}

function Read-PortableArchiveEntryBytes {
    param(
        [Parameter(Mandatory)]$Entry,
        [Parameter(Mandatory)][long]$MaximumBytes
    )

    if ($Entry.Length -gt $MaximumBytes) {
        throw "Package metadata is oversized: $($Entry.FullName)"
    }
    $stream = $Entry.Open()
    $buffer = [IO.MemoryStream]::new()
    try {
        $stream.CopyTo($buffer)
        return ,$buffer.ToArray()
    }
    finally {
        $buffer.Dispose()
        $stream.Dispose()
    }
}

function Assert-PortablePackageArchive {
    param([Parameter(Mandatory)][IO.Stream]$InputStream)

    if (-not $InputStream.CanRead -or -not $InputStream.CanSeek) {
        throw 'Package verification requires a readable seekable stream.'
    }
    $InputStream.Position = 0
    $archive = [IO.Compression.ZipArchive]::new($InputStream, 'Read', $true)
    try {
        $seedMembers = @(
            'assets/network-seeds.json',
            'assets/network-seeds.public-key.hex',
            'assets/network-settings-v1.json'
        )
        $identityMembers = @(
            'assets/network-identity-v1.json',
            'assets/identity-onboarding-v1.json'
        )
        $archiveNames = @($archive.Entries | ForEach-Object FullName)
        $presentSeedMembers = @($seedMembers | Where-Object { $archiveNames -ccontains $_ })
        $presentIdentityMembers = @($identityMembers | Where-Object { $archiveNames -ccontains $_ })
        if ($presentSeedMembers.Count -ne 0 -and $presentSeedMembers.Count -ne $seedMembers.Count) {
            throw 'The package contains an incomplete network-seed asset set.'
        }
        if ($presentIdentityMembers.Count -ne 0 -and $presentIdentityMembers.Count -ne $identityMembers.Count) {
            throw 'The package contains an incomplete chain identity asset set.'
        }
        $includeSeeds = $presentSeedMembers.Count -eq $seedMembers.Count
        $includeIdentity = $presentIdentityMembers.Count -eq $identityMembers.Count
        $hasAssets = $includeSeeds -or $includeIdentity
        $files = @(Get-PortablePackageMembers `
            -IncludeNetworkSeeds:$includeSeeds `
            -IncludeIdentityConfigs:$includeIdentity)
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $entries = [Collections.Generic.Dictionary[string, object]]::new(
            [StringComparer]::Ordinal
        )
        $directorySeen = $false
        $total = [long]0
        foreach ($entry in $archive.Entries) {
            if ($entry.FullName.EndsWith('/', [StringComparison]::Ordinal)) {
                if ($directorySeen -or $entry.FullName -cne 'assets/' -or
                    -not $hasAssets) {
                    throw "Unexpected package directory entry: $($entry.FullName)"
                }
                $directorySeen = $true
                continue
            }
            if ($entry.FullName -cnotin $files -or -not $seen.Add($entry.FullName)) {
                throw "Unexpected or repeated package entry: $($entry.FullName)"
            }
            if ($entry.Length -le 0 -or $entry.Length -gt 256MB) {
                throw "Invalid package member size: $($entry.FullName)"
            }
            $total += $entry.Length
            if ($total -gt 1GB) { throw 'The unpacked package is too large.' }
            $entries.Add($entry.FullName, $entry)
        }
        if ($seen.Count -ne $files.Count) { throw 'The package is incomplete.' }

        $manifestBytes = Read-PortableArchiveEntryBytes `
            -Entry $entries['SHA256SUMS.txt'] `
            -MaximumBytes 64KB
        if (@($manifestBytes | Where-Object { $_ -gt 127 }).Count) {
            throw 'The package hash manifest must be ASCII.'
        }
        $manifestText = [Text.Encoding]::ASCII.GetString($manifestBytes)
        if (-not $manifestText.EndsWith("`n", [StringComparison]::Ordinal) -or
            $manifestText.Contains("`r") -or $manifestText.EndsWith("`n`n", [StringComparison]::Ordinal)) {
            throw 'The package hash manifest must use one LF-terminated line per member.'
        }
        $lines = $manifestText.Substring(0, $manifestText.Length - 1).Split("`n")
        $hashedFiles = @($files | Where-Object { $_ -cne 'SHA256SUMS.txt' })
        if ($lines.Count -ne $hashedFiles.Count) {
            throw 'The package hash manifest does not cover every package member.'
        }
        for ($index = 0; $index -lt $hashedFiles.Count; $index++) {
            if ($lines[$index] -cnotmatch '\A([0-9a-f]{64})  ([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)\z') {
                throw 'The package hash manifest contains a non-canonical entry.'
            }
            $expectedHash = $Matches[1]
            $expectedName = $Matches[2]
            if ($expectedName -cne $hashedFiles[$index]) {
                throw 'The package hash manifest is not in canonical path order.'
            }
            $memberStream = $entries[$expectedName].Open()
            $sha256 = [Security.Cryptography.SHA256]::Create()
            try { $actualBytes = $sha256.ComputeHash($memberStream) }
            finally {
                $sha256.Dispose()
                $memberStream.Dispose()
            }
            $actualHash = [Convert]::ToHexString($actualBytes).ToLowerInvariant()
            if ($actualHash -cne $expectedHash) {
                throw "Package member hash mismatch: $expectedName"
            }
        }

        if ($includeSeeds) {
            try {
                $seedEnvelopeBytes = Read-PortableArchiveEntryBytes `
                    -Entry $entries['assets/network-seeds.json'] `
                    -MaximumBytes 16KB
                $seedKeyBytes = Read-PortableArchiveEntryBytes `
                    -Entry $entries['assets/network-seeds.public-key.hex'] `
                    -MaximumBytes 128
                $networkSettingsBytes = Read-PortableArchiveEntryBytes `
                    -Entry $entries['assets/network-settings-v1.json'] `
                    -MaximumBytes 16KB
                $seedEnvelope = [Text.UTF8Encoding]::new($false, $true).GetString($seedEnvelopeBytes) |
                    ConvertFrom-Json -AsHashtable
                $networkSettings = [Text.UTF8Encoding]::new($false, $true).GetString($networkSettingsBytes) |
                    ConvertFrom-Json -AsHashtable
                $seedPublicKey = [Text.Encoding]::ASCII.GetString($seedKeyBytes).Trim()
            }
            catch {
                throw 'The packaged network seed assets are malformed.'
            }
            if ($seedPublicKey -notmatch '^(?:0x)?[0-9a-fA-F]{64}$') {
                throw 'The packaged network seed public key is invalid.'
            }
            $seedPublicKey = $seedPublicKey -replace '^0x', ''
            if ($networkSettings.version -ne 1 -or
                $networkSettings.address_scope -cne 'hybrid' -or
                $networkSettings.listen_on_interfaces -ne $true -or
                $networkSettings.tcp_port -ne 4001 -or
                $networkSettings.quic_port -ne 4002 -or
                $networkSettings.auto_connect_authorized -ne $false -or
                @($networkSettings.disconnected_peers).Count -ne 0 -or
                @($networkSettings.relay_addresses).Count -ne 0 -or
                @($networkSettings.storage_addresses).Count -ne 0 -or
                @($networkSettings.bootstrap_multiaddrs).Count -ne 0 -or
                $networkSettings.network_seed_public_key -cne $seedPublicKey.ToLowerInvariant() -or
                $networkSettings.network_seed_network_id -cne $seedEnvelope.payload.network_id -or
                $networkSettings.loopback_groups -ne $true) {
                throw 'The packaged network settings do not match the signed seed identity.'
            }
        }
        if ($includeIdentity) {
            try {
                $networkIdentityBytes = Read-PortableArchiveEntryBytes `
                    -Entry $entries['assets/network-identity-v1.json'] `
                    -MaximumBytes 64KB
                $onboardingBytes = Read-PortableArchiveEntryBytes `
                    -Entry $entries['assets/identity-onboarding-v1.json'] `
                    -MaximumBytes 64KB
                $networkIdentity = [Text.UTF8Encoding]::new($false, $true).GetString($networkIdentityBytes) |
                    ConvertFrom-Json -AsHashtable
                $onboarding = [Text.UTF8Encoding]::new($false, $true).GetString($onboardingBytes) |
                    ConvertFrom-Json -AsHashtable
            }
            catch {
                throw 'The packaged chain identity assets are malformed.'
            }
            if ($networkIdentity.version -ne 1 -or
                $networkIdentity.resolver.deployment.version -ne 1 -or
                $networkIdentity.resolver.consensus.chain_id -ne $networkIdentity.resolver.deployment.chain_id -or
                $networkIdentity.http.version -ne 1 -or
                $onboarding.version -ne 1 -or
                $onboarding.submission.mode -cnotin @('sponsor', 'self_pay', 'fallback')) {
                throw 'The packaged chain identity/onboarding settings are inconsistent.'
            }
        }

        $layoutBytes = Read-PortableArchiveEntryBytes `
            -Entry $entries['package-layout.txt'] `
            -MaximumBytes 128
        if ([Text.Encoding]::ASCII.GetString($layoutBytes) -cne (Get-PortableLayoutVersion)) {
            throw 'The package layout marker is incompatible.'
        }
        $pointerBytes = Read-PortableArchiveEntryBytes `
            -Entry $entries['active-release.txt'] `
            -MaximumBytes 128
        if ([Text.Encoding]::ASCII.GetString($pointerBytes) -cne 'base') {
            throw 'The package active-release marker must be base.'
        }
        $sbomBytes = Read-PortableArchiveEntryBytes `
            -Entry $entries['sbom.cdx.json'] `
            -MaximumBytes 8MB
        try {
            $sbomText = [Text.UTF8Encoding]::new($false, $true).GetString($sbomBytes)
            $sbom = $sbomText | ConvertFrom-Json -AsHashtable
        }
        catch {
            throw 'The package SBOM is not valid UTF-8 JSON.'
        }
        if ($sbom.bomFormat -cne 'CycloneDX' -or $sbom.specVersion -cne '1.6' -or
            $sbom.metadata.component.name -cne 'ASL' -or
            $sbom.metadata.component.version -cnotmatch '\A[0-9]+\.[0-9]+\.[0-9]+(?:\+[0-9A-Za-z.-]+)?\z') {
            throw 'The package SBOM does not match the Windows release contract.'
        }
        $sbomLayout = @($sbom.metadata.properties | Where-Object {
            $_.name -ceq 'asl:package_layout'
        })
        if ($sbomLayout.Count -ne 1 -or
            $sbomLayout[0].value -cne (Get-PortableLayoutVersion)) {
            throw 'The package SBOM layout property is incompatible.'
        }
        return [PSCustomObject]@{
            Members = $files
            HasNetworkSeeds = $includeSeeds
            HasIdentityConfigs = $includeIdentity
        }
    }
    finally {
        $archive.Dispose()
        $InputStream.Position = 0
    }
}

function Assert-PortableAuthenticode {
    param(
        [Parameter(Mandatory)][IO.Stream]$InputStream,
        [Parameter(Mandatory)][string]$ScratchRoot
    )

    $scratch = [IO.Path]::GetFullPath($ScratchRoot)
    [void][IO.Directory]::CreateDirectory($scratch)
    Assert-PortablePath $scratch -Directory
    $working = Join-Path $scratch ('.asl-authenticode-' + [guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($working)
    $executables = @('asl.exe', 'asl-core.exe', 'asl-net.exe', 'asl-worker.exe', 'asl-extractor.exe', 'asl-ui.exe')
    try {
        $InputStream.Position = 0
        $archive = [IO.Compression.ZipArchive]::new($InputStream, 'Read', $true)
        try {
            foreach ($name in $executables) {
                $matches = @($archive.Entries | Where-Object { $_.FullName -ceq $name })
                if ($matches.Count -ne 1) { throw "Authenticode member is missing or repeated: $name" }
                $destination = Join-Path $working $name
                $input = $matches[0].Open()
                $output = [IO.File]::Open($destination, 'CreateNew', 'Write', 'None')
                try { $input.CopyTo($output) }
                finally {
                    $output.Dispose()
                    $input.Dispose()
                }
                $signature = Get-AuthenticodeSignature -LiteralPath $destination
                if ($signature.Status -ne 'Valid') {
                    throw "Authenticode verification failed for $name`: $($signature.StatusMessage)"
                }
            }
        }
        finally { $archive.Dispose() }
    }
    finally {
        $InputStream.Position = 0
        foreach ($name in $executables) {
            [IO.File]::Delete((Join-Path $working $name))
        }
        if ([IO.Directory]::Exists($working)) { [IO.Directory]::Delete($working) }
    }
}

function New-PortableRollbackMetadata {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$PreviousPointer,
        [Parameter(Mandatory)][string]$ActivePointer,
        [Parameter(Mandatory)][string]$PackageSha256,
        [Parameter(Mandatory)][string]$ManifestSha256
    )

    [void](Resolve-PortableReleaseRecord -Root $Root -Record $PreviousPointer)
    [void](Resolve-PortableReleaseRecord -Root $Root -Record $ActivePointer)
    if ($PackageSha256 -cnotmatch '\A[0-9a-f]{64}\z' -or
        $ManifestSha256 -cnotmatch '\A[0-9a-f]{64}\z') {
        throw 'Rollback metadata requires lowercase SHA-256 values.'
    }
    $metadata = [ordered]@{
        format_version = 1
        previous_pointer = $PreviousPointer
        active_pointer = $ActivePointer
        package_sha256 = $PackageSha256
        manifest_sha256 = $ManifestSha256
        recorded_at_utc = [DateTime]::UtcNow.ToString(
            'yyyy-MM-ddTHH:mm:ss.fffffffZ',
            [Globalization.CultureInfo]::InvariantCulture
        )
    }
    return ($metadata | ConvertTo-Json -Compress)
}

function Get-PortableRollbackMetadata {
    param([Parameter(Mandatory)][string]$Root)

    $path = Join-Path $Root 'rollback-release.json'
    Assert-PortablePath $path
    if ((Get-Item -LiteralPath $path).Length -gt 4096) {
        throw 'Rollback metadata is oversized.'
    }
    $metadata = [IO.File]::ReadAllText($path) | ConvertFrom-Json -AsHashtable
    $required = @(
        'format_version', 'previous_pointer', 'active_pointer',
        'package_sha256', 'manifest_sha256', 'recorded_at_utc'
    )
    if ($metadata.Count -ne $required.Count -or
        @($required | Where-Object { -not $metadata.ContainsKey($_) }).Count) {
        throw 'Rollback metadata has an unsupported shape.'
    }
    if ($metadata.format_version -ne 1 -or
        $metadata.package_sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or
        $metadata.manifest_sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or
        $metadata.recorded_at_utc -cnotmatch '\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z\z') {
        throw 'Rollback metadata contains invalid values.'
    }
    [void](Resolve-PortableReleaseRecord -Root $Root -Record $metadata.previous_pointer)
    [void](Resolve-PortableReleaseRecord -Root $Root -Record $metadata.active_pointer)
    return $metadata
}

function Publish-PortableReleaseState {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$PendingPointer,
        [Parameter(Mandatory)][string]$RollbackMetadata
    )

    $rootPath = [IO.Path]::GetFullPath($Root).TrimEnd('\', '/')
    $pendingPath = [IO.Path]::GetFullPath($PendingPointer)
    if ([IO.Path]::GetDirectoryName($pendingPath).TrimEnd('\', '/') -cne $rootPath) {
        throw 'Pending release pointer must be inside the portable root.'
    }
    Assert-PortablePath $pendingPath
    $pointer = Join-Path $rootPath 'active-release.txt'
    $rollbackPath = Join-Path $rootPath 'rollback-release.json'
    $pendingRollback = Join-Path $rootPath ('.rollback-' + [guid]::NewGuid().ToString('N'))
    $hadRollback = Test-Path -LiteralPath $rollbackPath -PathType Leaf
    $previousRollback = if ($hadRollback) {
        Assert-PortablePath $rollbackPath
        [IO.File]::ReadAllBytes($rollbackPath)
    } else { $null }
    $rollbackBytes = [Text.UTF8Encoding]::new($false).GetBytes($RollbackMetadata)
    $rollbackFile = [IO.File]::Open($pendingRollback, 'CreateNew', 'Write', 'None')
    try {
        $rollbackFile.Write($rollbackBytes, 0, $rollbackBytes.Length)
        $rollbackFile.Flush($true)
    }
    finally { $rollbackFile.Dispose() }

    $metadataPublished = $false
    try {
        [IO.File]::Move($pendingRollback, $rollbackPath, $true)
        $metadataPublished = $true
        [IO.File]::Move($pendingPath, $pointer, $true)
    }
    catch {
        if ($metadataPublished) {
            if ($hadRollback) {
                $restore = Join-Path $rootPath ('.rollback-restore-' + [guid]::NewGuid().ToString('N'))
                [IO.File]::WriteAllBytes($restore, $previousRollback)
                [IO.File]::Move($restore, $rollbackPath, $true)
            }
            else {
                [IO.File]::Delete($rollbackPath)
            }
        }
        throw
    }
    finally {
        [IO.File]::Delete($pendingRollback)
    }
}

function Initialize-AslFirewallNative {
    if ('AslFirewall.Native' -as [type]) {
        return
    }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace AslFirewall {
    [StructLayout(LayoutKind.Sequential)]
    internal struct SID_AND_ATTRIBUTES {
        internal IntPtr Sid;
        internal uint Attributes;
    }

    internal static class Native {
        [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
        internal static extern int CreateAppContainerProfile(
            string name,
            string displayName,
            string description,
            [In] SID_AND_ATTRIBUTES[] capabilities,
            uint capabilityCount,
            out IntPtr sid);

        [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
        internal static extern int DeriveAppContainerSidFromAppContainerName(
            string name,
            out IntPtr sid);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern bool ConvertStringSidToSidW(string value, out IntPtr sid);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr value);

        [DllImport("advapi32.dll")]
        internal static extern IntPtr FreeSid(IntPtr sid);

        [DllImport("kernel32.dll")]
        internal static extern IntPtr LocalFree(IntPtr value);
    }

    public static class Profile {
        private const uint SE_GROUP_ENABLED = 0x4;
        private const int ALREADY_EXISTS = unchecked((int)0x800700B7);

        public static string Ensure(string name) {
            if (string.IsNullOrWhiteSpace(name) || name.Length > 64) {
                throw new ArgumentException("Invalid AppContainer profile name.");
            }
            SID_AND_ATTRIBUTES[] capabilities = new SID_AND_ATTRIBUTES[2];
            IntPtr first = IntPtr.Zero;
            IntPtr second = IntPtr.Zero;
            IntPtr sid = IntPtr.Zero;
            try {
                if (!Native.ConvertStringSidToSidW("S-1-15-3-2", out first) ||
                    !Native.ConvertStringSidToSidW("S-1-15-3-3", out second)) {
                    throw new InvalidOperationException("Cannot create AppContainer capability SIDs.");
                }
                capabilities[0] = new SID_AND_ATTRIBUTES {
                    Sid = first,
                    Attributes = SE_GROUP_ENABLED
                };
                capabilities[1] = new SID_AND_ATTRIBUTES {
                    Sid = second,
                    Attributes = SE_GROUP_ENABLED
                };
                int result = Native.CreateAppContainerProfile(
                    name, name, name, capabilities, (uint)capabilities.Length, out sid);
                if (result == ALREADY_EXISTS) {
                    result = Native.DeriveAppContainerSidFromAppContainerName(name, out sid);
                }
                if (result < 0) {
                    Marshal.ThrowExceptionForHR(result);
                }
                IntPtr text;
                if (!Native.ConvertSidToStringSidW(sid, out text)) {
                    throw new InvalidOperationException(
                        "Cannot format the AppContainer SID.",
                        new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()));
                }
                try {
                    return Marshal.PtrToStringUni(text);
                }
                finally {
                    Native.LocalFree(text);
                }
            }
            finally {
                if (sid != IntPtr.Zero) { Native.FreeSid(sid); }
                if (first != IntPtr.Zero) { Native.LocalFree(first); }
                if (second != IntPtr.Zero) { Native.LocalFree(second); }
            }
        }
    }
}
'@
}

function Set-AslFirewallRule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('Status', 'Allow', 'AllowLan', 'Remove')][string]$Action,
        [Parameter(Mandatory)][ValidatePattern('^asl\.net\.[0-9a-f]{32}$')][string]$ProfileName,
        [Parameter(Mandatory)][string]$NetProgram,
        [ValidateSet('Domain', 'Private', 'Public')]
        [string[]]$NetworkProfiles = @('Domain', 'Private'),
        [ValidateRange(1, 65535)][int]$TcpPort = 4001,
        [ValidateRange(1, 65535)][int]$QuicPort = 4002
    )

    $mdnsPort = 5353
    $prefix = "ASL-$ProfileName-"
    $tcpName = "$prefix-TCP"
    $udpName = "$prefix-UDP"
    $lanTcpName = "$prefix-LAN-TCP"
    $lanQuicName = "$prefix-LAN-QUIC"
    $lanMdnsName = "$prefix-LAN-MDNS"
    $program = (Resolve-Path -LiteralPath $NetProgram -ErrorAction Stop).Path
    if ([IO.Path]::GetFileName($program) -ne 'asl-net.exe') {
        throw 'Firewall program must be asl-net.exe.'
    }

    $existing = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
        Where-Object {
            $_.Name -eq $tcpName -or $_.Name -eq $udpName -or
            $_.Name -eq $lanTcpName -or $_.Name -eq $lanQuicName -or
            $_.Name -eq $lanMdnsName
        })
    if ($Action -eq 'Status') {
        $rules = foreach ($rule in $existing) {
            $ports = $rule | Get-NetFirewallPortFilter
            $application = $rule | Get-NetFirewallApplicationFilter
            [ordered]@{
                name = $rule.Name
                enabled = $rule.Enabled.ToString()
                direction = $rule.Direction.ToString()
                action = $rule.Action.ToString()
                profiles = $rule.Profile.ToString()
                protocol = $ports.Protocol.ToString()
                local_port = $ports.LocalPort
                program = $application.Program
                package = $application.Package
            }
        }
        [ordered]@{
            profile_name = $ProfileName
            expected_ports = @($TcpPort, $QuicPort, $mdnsPort)
            rules = @($rules)
        } | ConvertTo-Json -Depth 8 -Compress
        return
    }

    foreach ($rule in $existing) {
        $rule | Remove-NetFirewallRule -ErrorAction Stop
    }
    if ($Action -eq 'Remove') {
        [ordered]@{ profile_name = $ProfileName; removed = $true } |
            ConvertTo-Json -Compress
        return
    }

    Initialize-AslFirewallNative
    $packageSid = [AslFirewall.Profile]::Ensure($ProfileName)
    if ($Action -eq 'AllowLan') {
        $common = @{
            PolicyStore = 'PersistentStore'
            Direction = 'Inbound'
            Action = 'Allow'
            Program = $program
            Package = $packageSid
            Profile = 'Any'
            EdgeTraversalPolicy = 'Block'
            LocalAddress = 'Any'
            RemoteAddress = @(
                'LocalSubnet',
                '10.0.0.0/8',
                '172.16.0.0/12',
                '192.168.0.0/16',
                '169.254.0.0/16',
                'fc00::/7'
            )
        }
        $created = @()
        try {
            $tcp = New-NetFirewallRule @common -Protocol TCP -LocalPort $tcpPort `
                -Name $lanTcpName -DisplayName $lanTcpName -ErrorAction Stop
            $created += $tcp
            $quic = New-NetFirewallRule @common -Protocol UDP -LocalPort $quicPort `
                -Name $lanQuicName -DisplayName $lanQuicName -ErrorAction Stop
            $created += $quic
            $mdns = New-NetFirewallRule @common -Protocol UDP -LocalPort $mdnsPort `
                -Name $lanMdnsName -DisplayName $lanMdnsName -ErrorAction Stop
            $created += $mdns
        }
        catch {
            foreach ($rule in $created) {
                $rule | Remove-NetFirewallRule -ErrorAction SilentlyContinue
            }
            throw
        }
        [ordered]@{
            profile_name = $ProfileName
            package = $packageSid
            profiles = @('Any')
            remote_addresses = $common.RemoteAddress
            tcp_port = $tcpPort
            quic_port = $quicPort
            mdns_port = $mdnsPort
            rules = @($tcp.Name, $quic.Name, $mdns.Name)
        } | ConvertTo-Json -Depth 8 -Compress
        return
    }

    $common = @{
        PolicyStore = 'PersistentStore'
        Direction = 'Inbound'
        Action = 'Allow'
        Program = $program
        Package = $packageSid
        Protocol = 'TCP'
        LocalPort = $tcpPort
        Profile = $NetworkProfiles
        EdgeTraversalPolicy = 'Block'
        LocalAddress = 'Any'
        RemoteAddress = 'Any'
    }
    $tcp = New-NetFirewallRule @common -Name $tcpName -DisplayName $tcpName -ErrorAction Stop
    $common.Protocol = 'UDP'
    $common.LocalPort = $quicPort
    $udp = New-NetFirewallRule @common -Name $udpName -DisplayName $udpName -ErrorAction Stop
    $mdnsCommon = $common.Clone()
    $mdnsCommon.Protocol = 'UDP'
    $mdnsCommon.LocalPort = $mdnsPort
    $mdnsCommon.RemoteAddress = @(
        'LocalSubnet',
        '10.0.0.0/8',
        '172.16.0.0/12',
        '192.168.0.0/16',
        '169.254.0.0/16',
        'fc00::/7'
    )
    $mdns = New-NetFirewallRule @mdnsCommon `
        -Name $lanMdnsName -DisplayName $lanMdnsName -ErrorAction Stop
    [ordered]@{
        profile_name = $ProfileName
        package = $packageSid
        profiles = $NetworkProfiles
        tcp_port = $tcpPort
        quic_port = $quicPort
        mdns_port = $mdnsPort
        mdns_remote_addresses = $mdnsCommon.RemoteAddress
        rules = @($tcp.Name, $udp.Name, $mdns.Name)
    } | ConvertTo-Json -Depth 8 -Compress
}
