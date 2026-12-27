# Disposable Windows runner only. No public release or package-source writes.
param(
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][string]$SourceCommit,
    [Parameter(Mandatory)][string]$ScoopRoot,
    [Parameter(Mandatory)][string]$Canary,
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][string]$Manifest,
    [Parameter(Mandatory)][string]$Receipt
)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_OS -cne 'Windows' -or -not $env:RUNNER_TEMP) {
    throw 'Run this lifecycle only on a disposable GitHub Windows runner'
}
$runnerTemp = [IO.Path]::GetFullPath($env:RUNNER_TEMP)
$work = Join-Path $runnerTemp ("separately-package-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$scoop = Join-Path (Resolve-Path -LiteralPath $ScoopRoot) 'bin\scoop.ps1'
$env:SCOOP = Join-Path $work 'scoop'
$env:SCOOP_GLOBAL = Join-Path $work 'scoop-global'
$env:XDG_CONFIG_HOME = Join-Path $work 'tool-config'
$env:SEPARATELY_HOME = Join-Path $work 'profile-store'
$env:SEPARATELY_RECIPES_DIR = Join-Path $work 'recipes'
$env:SEPARATELY_APPS_DIR = Join-Path $work 'apps'
New-Item -ItemType Directory -Path $env:SEPARATELY_RECIPES_DIR, $env:SEPARATELY_APPS_DIR | Out-Null
$result = [ordered]@{
    schema = 1
    sourceCommit = $SourceCommit
    expectedVersion = $Version
    installMethod = 'Scoop user-scope local manifest, loopback archive'
    fixture = 'Bundled canary-app test fixture, no vendor sign-in'
    runnerOS = (Get-CimInstance Win32_OperatingSystem).Caption
    runnerBuild = (Get-CimInstance Win32_OperatingSystem).BuildNumber
    stage = 'preflight'
    verified = $false
}
$server = $null
function Invoke-Checked {
    param([string]$Program, [string[]]$Arguments)
    $output = & $Program @Arguments
    $code = $LASTEXITCODE
    if ($code -ne 0) { throw "Command failed ($code): $Program $($Arguments -join ' ') [ $output ]" }
    $output
}
try {
    $Archive = (Resolve-Path -LiteralPath $Archive).Path
    $Manifest = (Resolve-Path -LiteralPath $Manifest).Path
    $Canary = (Resolve-Path -LiteralPath $Canary).Path
    $result.scoopCommit = (Invoke-Checked 'git' @('-C', $ScoopRoot, 'rev-parse', 'HEAD')).Trim()
    if ($result.scoopCommit -cne 'e6aa3b366bdee8ed138c1e0f7b85192ebdd35d0f') { throw 'Unexpected Scoop source' }
    $result.packageSha256 = (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash.ToLowerInvariant()
    $m = Get-Content -Raw -LiteralPath $Manifest | ConvertFrom-Json
    $assetName = Split-Path -Leaf $Archive
    $port = 8123
    $url = "http://127.0.0.1:$port/$assetName"
    $arch = $m.architecture.'64bit'
    if ($assetName -cne "separately-v$Version-x86_64-pc-windows-msvc.zip" -or
        $m.version -cne $Version -or $arch.url -cne $url -or
        $arch.hash -cne $result.packageSha256 -or $arch.bin -cne 'separately.exe') {
        throw 'Manifest must install this version and checksum from the runner loopback'
    }
    $zip = [IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        $stream = $zip.GetEntry('separately.exe').Open()
        try {
            $result.zipExecutableSha256 = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
        } finally { $stream.Dispose() }
    } finally { $zip.Dispose() }

    $result.stage = 'serve-unpublished-archive'
    $serverInfo = [Diagnostics.ProcessStartInfo]::new()
    $serverInfo.FileName = (Get-Command python -CommandType Application -ErrorAction Stop).Source
    $serverInfo.UseShellExecute = $false
    foreach ($arg in @('-m', 'http.server', "$port", '--bind', '127.0.0.1', '--directory', (Split-Path -Parent $Archive))) {
        $serverInfo.ArgumentList.Add($arg)
    }
    $server = [Diagnostics.Process]::Start($serverInfo)
    $ready = $false
    for ($i = 0; $i -lt 20 -and -not $ready; $i++) {
        if ($server.HasExited) { throw 'Loopback package server exited early' }
        try {
            $head = Invoke-WebRequest -Uri $url -Method Head -TimeoutSec 1
            $ready = $head.StatusCode -eq 200
        } catch { Start-Sleep -Milliseconds 200 }
    }
    if (-not $ready) { throw 'Unpublished archive was not served on loopback' }

    $result.stage = 'install'
    # Scoop executes in separate PowerShell processes so its exit never ends this test script.
    $common = @('-NoProfile', '-NonInteractive', '-File', $scoop)
    $shim = Join-Path $env:SCOOP 'shims\separately.exe'
    $appRoot = Join-Path $env:SCOOP 'apps\separately'
    if ((Test-Path -LiteralPath $appRoot) -or (Test-Path -LiteralPath $shim)) { throw 'Expected a fresh package root' }
    Invoke-Checked 'pwsh' ($common + @('install', '--no-update-scoop', '--no-cache', $Manifest)) | Write-Host
    $prefix = (Invoke-Checked 'pwsh' ($common + @('prefix', 'separately'))).Trim()
    if (-not $prefix.StartsWith($appRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Installed prefix is outside the disposable Scoop root'
    }
    $installed = Join-Path $prefix 'separately.exe'
    $result.installedExecutableSha256 = (Get-FileHash -LiteralPath $installed -Algorithm SHA256).Hash
    if ($result.installedExecutableSha256 -cne $result.zipExecutableSha256) { throw 'Installed binary differs from the packaged binary' }
    $result.installedVersion = (Invoke-Checked $shim @('--version')).Trim()
    if ($result.installedVersion -cne "separately $Version") { throw 'Scoop shim reported the wrong version' }

    $result.stage = 'create-and-first-launch-two-profiles'
    # The recipe passes a real private data directory to the existing canary executable.
    $recipe = @"
schema: 1
id: package-canary
name: Windows package canary
status: untested
oauth_mode: none
detect:
  windows: ['$Canary']
executables:
  windows: ['$Canary']
args: [--user-data-dir={profile_dir}, --token=package-reopen]
verification:
  tier: untested
  verified_os: []
  last_verified: null
"@
    Set-Content -LiteralPath (Join-Path $env:SEPARATELY_RECIPES_DIR 'package-canary.yaml') -Value $recipe -Encoding utf8NoBOM
    $profilePaths = [ordered]@{}
    foreach ($name in @('work', 'home')) {
        Invoke-Checked $shim @('add', 'package-canary', $name) | Write-Host
        $dir = Join-Path $env:SEPARATELY_HOME "profiles\package-canary\$name"
        $settings = Join-Path $dir 'data\settings.json'
        $token = Join-Path $dir 'data\token.txt'
        Set-Content -LiteralPath $settings -Value ('{"marker":"' + $name + '-only"}') -Encoding utf8NoBOM
        Invoke-Checked $shim @('run', 'package-canary', $name) | Write-Host
        if ((Get-Content -LiteralPath $token -Raw).Trim() -cne 'package-reopen') {
            throw "Initial launch did not write its own marker: $name"
        }
        $profilePaths[$name] = @{
            shortcut = Join-Path $dir "package-canary-$name.lnk"
            token = $token
            lock = Join-Path $dir 'data\lock'
            settings = $settings
            settingsHash = (Get-FileHash -LiteralPath $settings -Algorithm SHA256).Hash
        }
    }
    foreach ($p in $profilePaths.Values) { Remove-Item -LiteralPath $p.token }

    $result.stage = 'reopen-both-native-shortcuts'
    $shell = New-Object -ComObject WScript.Shell
    $reopened = @()
    foreach ($name in @('work', 'home')) {
        $p = $profilePaths[$name]
        if (-not (Test-Path -LiteralPath $p.shortcut -PathType Leaf)) { throw "Profile shortcut does not exist: $name" }
        $target = $shell.CreateShortcut($p.shortcut).TargetPath
        $resolved = [IO.Path]::GetFullPath($target)
        if (-not $resolved.StartsWith($appRoot + '\', [StringComparison]::OrdinalIgnoreCase) -or
            (Get-FileHash -LiteralPath $resolved -Algorithm SHA256).Hash -cne $result.zipExecutableSha256) {
            throw "Profile shortcut does not target the installed package: $name"
        }
        $start = [Diagnostics.ProcessStartInfo]::new()
        $start.FileName = $p.shortcut
        $start.UseShellExecute = $true
        $null = [Diagnostics.Process]::Start($start)
        $limit = [Diagnostics.Stopwatch]::StartNew()
        while (((-not (Test-Path -LiteralPath $p.token)) -or (Test-Path -LiteralPath $p.lock)) -and
            $limit.Elapsed.TotalSeconds -lt 20) { Start-Sleep -Milliseconds 100 }
        if ((Test-Path -LiteralPath $p.lock) -or
            (Get-Content -LiteralPath $p.token -Raw).Trim() -cne 'package-reopen') { throw "Native profile reopen failed: $name" }
        if ((Get-FileHash -LiteralPath $p.settings -Algorithm SHA256).Hash -cne $p.settingsHash) { throw "Reopen altered saved settings: $name" }
        if ($name -ceq 'work' -and (Test-Path -LiteralPath $profilePaths['home'].token)) {
            throw 'Work shortcut also opened or wrote into Home'
        }
        if ($name -ceq 'home' -and
            (Get-Item -LiteralPath $profilePaths['work'].token).LastWriteTimeUtc -ne $profilePaths['work'].tokenWritten) {
            throw 'Home shortcut also wrote into Work'
        }
        $p.tokenWritten = (Get-Item -LiteralPath $p.token).LastWriteTimeUtc
        $p.tokenHash = (Get-FileHash -LiteralPath $p.token -Algorithm SHA256).Hash
        $reopened += $name
    }
    $result.nativeShortcutsReopened = $reopened
    $catalog = Join-Path $env:SEPARATELY_HOME 'profiles.json'
    $catalogHash = (Get-FileHash -LiteralPath $catalog -Algorithm SHA256).Hash

    $result.stage = 'uninstall-and-preserve-profile-data'
    Invoke-Checked 'pwsh' ($common + @('uninstall', 'separately')) | Write-Host
    if ((Test-Path -LiteralPath $installed) -or (Test-Path -LiteralPath (Join-Path $appRoot $Version)) -or
        (Get-ChildItem -LiteralPath (Join-Path $env:SCOOP 'shims') -Filter 'separately.*' -ErrorAction SilentlyContinue)) {
        throw 'Uninstall left the installed package or shims behind'
    }
    if ((Get-FileHash -LiteralPath $catalog -Algorithm SHA256).Hash -cne $catalogHash) { throw 'Uninstall changed the profile catalog' }
    foreach ($name in $profilePaths.Keys) {
        $p = $profilePaths[$name]
        if ((Get-FileHash -LiteralPath $p.settings -Algorithm SHA256).Hash -cne $p.settingsHash -or
            (Get-FileHash -LiteralPath $p.token -Algorithm SHA256).Hash -cne $p.tokenHash) {
            throw "Uninstall changed profile data: $name"
        }
    }
    $result.uninstallPreservedBothProfiles = $true
    $result.stage = 'complete'
    $result.verified = $true
} catch {
    $result.failure = $_.Exception.Message
    throw
} finally {
    if ($server -and -not $server.HasExited) { $server.Kill(); $server.WaitForExit() }
    $result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $Receipt -Encoding utf8NoBOM
    if ($env:GITHUB_STEP_SUMMARY) {
        "Scoop Windows package lifecycle: $($result.stage); verified=$($result.verified); SHA-256 $($result.packageSha256)" |
            Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Encoding utf8NoBOM
    }
}
