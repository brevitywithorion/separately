# Stamps only an unpublished release rehearsal checkout, with its lockfile.
param(
    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9]+\.[0-9]+\.[0-9]+\z')]
    [string]$Version,
    [Parameter(Mandatory)][string]$SourceCommit
)
$ErrorActionPreference = 'Stop'
if ($SourceCommit -cnotmatch '\A[0-9a-f]{40}\z') { throw 'Expected a full source SHA' }
$actual = & git rev-parse HEAD
if ($LASTEXITCODE -ne 0 -or $actual -cne $SourceCommit) { throw 'Source checkout did not match the requested SHA' }
$dirty = & git status --porcelain --untracked-files=no
if ($LASTEXITCODE -ne 0 -or $dirty) { throw 'Tracked files differ from the exact source checkout' }

$manifestPath = Join-Path (Get-Location) 'Cargo.toml'
$lockPath = Join-Path (Get-Location) 'Cargo.lock'
$manifest = [IO.File]::ReadAllText($manifestPath)
$lock = [IO.File]::ReadAllText($lockPath)
$manifestVersion = [regex]'(?m)^version = "([^"\r\n]+)"(?=\r?$)'
$lockVersion = [regex]'(?m)(^name = "separately"\r?\nversion = ")([^"\r\n]+)(")(?=\r?$)'
if ($manifestVersion.Matches($manifest).Count -ne 1 -or $lockVersion.Matches($lock).Count -ne 1 -or
    $manifestVersion.Match($manifest).Groups[1].Value -cne $lockVersion.Match($lock).Groups[2].Value) {
    throw 'Manifest and lockfile root versions must be unique and agree'
}
[IO.File]::WriteAllText($manifestPath, $manifestVersion.Replace($manifest, ('version = "' + $Version + '"'), 1))
[IO.File]::WriteAllText($lockPath, $lockVersion.Replace($lock, ('${1}' + $Version + '${3}'), 1))
Write-Host "Stamped exact checkout $SourceCommit as unpublished version $Version"
