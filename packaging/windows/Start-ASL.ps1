[CmdletBinding(DefaultParameterSetName = 'Desktop')]
param(
    [Parameter(Mandatory)][string]$DataDirectory,
    [Parameter(Mandatory, ParameterSetName = 'Background')][switch]$Background,
    [Parameter(Mandatory, ParameterSetName = 'ViewerOnly')][switch]$ViewerOnly
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Portable-Layout.ps1')
if ($DataDirectory -notmatch '^[A-Za-z]:[\\/]') {
    throw 'Specify an absolute local data directory.'
}
$dataRoot = [IO.Path]::GetFullPath($DataDirectory)
[void][IO.Directory]::CreateDirectory($dataRoot)
$release = (Get-PortableRelease $PSScriptRoot).Directory
$cli = Join-Path $release 'asl.exe'
$core = Join-Path $release 'asl-core.exe'
$viewer = Join-Path $release 'asl-ui.exe'
$runtime = Join-Path $release 'vcruntime140.dll'

# Windows PowerShell 5.1 can receive case-variant proxy names in the raw
# process environment. Do not enumerate Env:, because that provider itself
# throws when the raw block contains duplicate case variants.
$proxyNames = @('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY')
$proxyValues = @{}
foreach ($name in $proxyNames) {
    try {
        $value = [Environment]::GetEnvironmentVariable($name, 'Process')
        if ($null -ne $value) {
            $proxyValues[$name] = [string]$value
        }
    }
    catch {
    }
}
foreach ($name in $proxyNames) {
    [Environment]::SetEnvironmentVariable($name, $null, 'Process')
    [Environment]::SetEnvironmentVariable($name.ToLowerInvariant(), $null, 'Process')
}
foreach ($name in $proxyValues.Keys) {
    [Environment]::SetEnvironmentVariable($name, $proxyValues[$name], 'Process')
}

if (-not $ViewerOnly) {
    Assert-PortablePath $cli
    Assert-PortablePath $core
}
if (-not $Background) { Assert-PortablePath $viewer }
if ((-not $ViewerOnly) -or (-not $Background)) { Assert-PortablePath $runtime }
$previousRoot = $env:ASL_HOME
$viewerArguments = '--home "' + $dataRoot + '"'
try {
    $env:ASL_HOME = $dataRoot
    if ($ViewerOnly) {
        Start-Process -FilePath $viewer -ArgumentList $viewerArguments
        return
    }
    $setupOutput = @(& $cli setup --data-directory $dataRoot --json 2>&1)
    if ($LASTEXITCODE -ne 0) {
        $setupText = $setupOutput | Out-String
        if ($setupText -match 'ASL profile is in use by a running Core') {
            if (-not $Background) {
                Start-Process -FilePath $viewer -ArgumentList $viewerArguments
            }
            return
        }
        else {
            throw "ASL first-run setup failed. $setupText"
        }
    }
    $logRoot = Join-Path $dataRoot 'logs'
    [void][IO.Directory]::CreateDirectory($logRoot)
    $stdout = Join-Path $logRoot 'core-start.stdout.log'
    $stderr = Join-Path $logRoot 'core-start.stderr.log'
    $process = Start-Process -FilePath $core `
        -WindowStyle Hidden `
        -RedirectStandardOutput $stdout `
        -RedirectStandardError $stderr `
        -PassThru
    if (-not $Background) {
        $database = Join-Path $dataRoot 'state\asl.sqlite3'
        for ($attempt = 0; $attempt -lt 200; $attempt++) {
            if ($process.HasExited -or (Test-Path -LiteralPath $database -PathType Leaf)) {
                break
            }
            Start-Sleep -Milliseconds 100
        }
        if (-not (Test-Path -LiteralPath $database -PathType Leaf)) {
            if (-not $process.HasExited) {
                Stop-Process -Id $process.Id -Force
                Wait-Process -Id $process.Id -ErrorAction SilentlyContinue
            }
            $details = if (Test-Path -LiteralPath $stderr) {
                [IO.File]::ReadAllText($stderr).Trim()
            } else {
                ''
            }
            throw "ASL Core did not initialize $database. $details Logs: $stdout $stderr"
        }
        Start-Process -FilePath $viewer -ArgumentList $viewerArguments
    }
}
finally {
    $env:ASL_HOME = $previousRoot
}
