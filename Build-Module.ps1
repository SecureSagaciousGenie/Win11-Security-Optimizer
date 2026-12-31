<#
    Build-Module.ps1
    Author: Ahmad Shaukat
    Puts the PowerShell Gallery package together in dist\Win11SecurityOptimizer:
    the scripts of the release zip, the bundled Sysmon configuration, the license
    files and the small module in module\. It publishes nothing. Publishing is the
    "Publish to the PowerShell Gallery" workflow, started by hand.

    Usage:
      powershell -NoProfile -ExecutionPolicy Bypass -File .\Build-Module.ps1
#>
[CmdletBinding()]
param([string]$OutDir = (Join-Path $PSScriptRoot 'dist'))

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$core = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'src/SecurityCore.ps1') -Raw
if ($core -notmatch "(?m)^\s*Version\s*=\s*'(\d+\.\d+\.\d+)'") { throw 'No version found in src\SecurityCore.ps1.' }
$version = $Matches[1]

$out = Join-Path $OutDir 'Win11SecurityOptimizer'
if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Recurse -Force }
New-Item -ItemType Directory -Path $out -Force | Out-Null
foreach ($item in @('src', 'config', 'LICENSE', 'README.md', 'SECURITY.md', 'CHANGELOG.md', 'THIRD-PARTY-NOTICES.md')) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $item) -Destination $out -Recurse
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'module/Win11SecurityOptimizer.psm1') -Destination $out

$repo = 'https://github.com/SecureSagaciousGenie/Win11-Security-Optimizer'
$manifest = @{
    Path                 = (Join-Path $out 'Win11SecurityOptimizer.psd1')
    RootModule           = 'Win11SecurityOptimizer.psm1'
    ModuleVersion        = $version
    Guid                 = 'ab94a019-b39a-48fa-a687-7adf9195d013'
    Author               = 'Ahmad Shaukat'
    CompanyName          = 'Ahmad Shaukat'
    Copyright            = '(c) 2026 Ahmad Shaukat and contributors. MIT License.'
    Description          = 'Checks and hardens Windows 11 and looks for signs of compromise. Scans are read-only. Every fix is confirmed first and can be undone. Results carry the NIST SP 800-171, CIS and MITRE D3FEND numbers they support; the tool does not certify compliance. For computers you own or are authorized to administer.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport    = @('Invoke-W11SecurityScan', 'Start-W11SecurityOptimizer', 'Get-W11FrameworkMap')
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    Tags                 = @('Windows', 'Windows11', 'Security', 'Hardening', 'DFIR', 'Defender', 'Sysmon', 'BlueTeam', 'CIS', 'NIST', 'CMMC')
    LicenseUri           = "$repo/blob/main/LICENSE"
    ProjectUri           = $repo
    ReleaseNotes         = "$repo/releases/tag/v$version"
}
New-ModuleManifest @manifest
$check = Test-ModuleManifest -Path $manifest.Path
Write-Output ('Package {0} {1} is ready in {2}' -f $check.Name, $check.Version, $out)
