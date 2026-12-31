<#
    Win11SecurityOptimizer.psm1
    Author: Ahmad Shaukat
    Commands for the PowerShell Gallery package. The package holds the same
    scripts as the release zip. Every command starts them in a new Windows
    PowerShell without your profile, so nothing in this session is trusted and
    nothing in it is changed.
#>

function Get-ToolProgram {
    <# Windows PowerShell 5.1 by the path Windows reports, or an error elsewhere. #>
    $system = [System.Environment]::SystemDirectory
    $exe = if ($system) { [System.IO.Path]::Combine($system, 'WindowsPowerShell', 'v1.0', 'powershell.exe') } else { '' }
    if (-not $exe -or -not [System.IO.File]::Exists($exe)) { throw 'Windows 11 Security Optimizer needs Windows and Windows PowerShell 5.1.' }
    return $exe
}

function Invoke-W11SecurityScan {
    <#
    .SYNOPSIS
    Scans this PC and returns the results. Changes nothing.
    .DESCRIPTION
    Runs the read-only scan of Windows 11 Security Optimizer: security settings,
    signs of compromise and, with a saved baseline, what changed since. Each
    security result carries the NIST SP 800-171, CIS and MITRE D3FEND numbers it
    supports. An elevated session gives the full picture.
    .PARAMETER Deep
    Also looks at running processes and the event logs. Takes a few minutes.
    .PARAMETER OutJson
    Keeps the results as a JSON file.
    .PARAMETER OutHtml
    Also writes a report you can read and print.
    .EXAMPLE
    (Invoke-W11SecurityScan).Security | Where-Object Status -eq 'Fail' | Select-Object Name, Advice
    .EXAMPLE
    (Invoke-W11SecurityScan).Requirements | Format-Table Requirement, Title, Passed, Checks
    .EXAMPLE
    Invoke-W11SecurityScan -Deep -OutHtml C:\Reports\pc.html
    #>
    [CmdletBinding()]
    param([switch]$Deep, [string]$OutJson, [string]$OutHtml)
    $exe = Get-ToolProgram
    $keep = [bool]$OutJson
    $json = if ($keep) { $PSCmdlet.GetUnresolvedProviderPathFromPSPath($OutJson) } else { [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), ('w11so-{0}.json' -f [guid]::NewGuid().ToString('N'))) }
    $list = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PSScriptRoot 'src\Scan.ps1'), '-OutJson', $json)
    if ($OutHtml) { $list += @('-OutHtml', $PSCmdlet.GetUnresolvedProviderPathFromPSPath($OutHtml)) }
    if ($Deep) { $list += '-Deep' }
    try {
        & $exe @list | ForEach-Object { Write-Verbose $_ }
        if ($LASTEXITCODE -eq 3 -or -not (Test-Path -LiteralPath $json)) { throw 'The scan failed. Run it again with -Verbose to see why.' }
        return (Get-Content -LiteralPath $json -Raw | ConvertFrom-Json)
    } finally { if (-not $keep) { Remove-Item -LiteralPath $json -Force -ErrorAction SilentlyContinue } }
}

function Start-W11SecurityOptimizer {
    <#
    .SYNOPSIS
    Opens the window of Windows 11 Security Optimizer as administrator.
    .DESCRIPTION
    Windows asks for administrator rights first. Nothing is changed until you
    choose a fix and confirm it.
    .EXAMPLE
    Start-W11SecurityOptimizer
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param()
    $exe = Get-ToolProgram
    $gui = Join-Path $PSScriptRoot 'src\Optimizer.ps1'
    if ($PSCmdlet.ShouldProcess($gui, 'Start as administrator')) {
        Start-Process -FilePath $exe -Verb RunAs -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -STA -File "{0}"' -f $gui)
    }
}

function Get-W11FrameworkMap {
    <#
    .SYNOPSIS
    Lists which NIST SP 800-171, CIS and MITRE D3FEND numbers each check supports.
    .EXAMPLE
    Get-W11FrameworkMap | Where-Object { $_.Nist800171Rev2 -contains '3.3.1' }
    #>
    [CmdletBinding()]
    param()
    . (Join-Path $PSScriptRoot 'src/features/Frameworks.ps1')
    foreach ($id in @($script:FrameworkMap.Keys | Sort-Object)) {
        $r = $script:FrameworkMap[$id]
        [pscustomobject][ordered]@{ Check = $id; Nist800171Rev2 = $r.Nist800171Rev2; Nist800171Rev3 = $r.Nist800171Rev3; Cis = $r.Cis; CisMatch = $r.CisMatch; D3fend = $r.D3fend }
    }
}

Export-ModuleMember -Function Invoke-W11SecurityScan, Start-W11SecurityOptimizer, Get-W11FrameworkMap
