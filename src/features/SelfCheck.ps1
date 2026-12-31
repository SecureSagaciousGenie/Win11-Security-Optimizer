<#
    SelfCheck.ps1
    Author: Ahmad Shaukat
    One check about this tool itself: can a program without administrator rights
    change its files? If so it could change what you later run as administrator.
    Dot-sourced by SecurityCore.ps1.
#>

function Get-FolderWriter {
    <# The accounts, other than Administrators, SYSTEM and TrustedInstaller, that
       may change files in a folder. Read-only. #>
    param([Parameter(Mandatory)][string]$Path)
    $trusted = @('S-1-5-32-544', 'S-1-5-18', 'S-1-3-0', 'S-1-3-4', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    # Create files or folders, delete, change permissions, take ownership.
    $change = 0x2 -bor 0x4 -bor 0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000
    $acl = Get-Acl -LiteralPath $Path
    $who = New-Object System.Collections.ArrayList
    foreach ($ace in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
        $sid = [string]$ace.IdentityReference.Value
        if ($trusted -contains $sid -or [string]$ace.AccessControlType -ne 'Allow') { continue }
        if (([int]$ace.FileSystemRights -band $change) -ne 0 -and -not $who.Contains($sid)) { [void]$who.Add($sid) }
    }
    return @($who.ToArray())
}

function Get-ToolFolderFinding {
    param([string]$Path = (Join-Path $script:Core.RootPath 'src'))
    $name = 'Only administrators can change this tool'
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { return }
    try { $writers = @(Get-FolderWriter -Path $Path) } catch {
        return (New-Finding -Id 'TOOL-FOLDER' -Category 'This tool' -Name $name -Severity 'Info' -Status 'Error' -Observed 'Could not read' -Expected 'Yes' `
            -Detail ("The permissions of {0} could not be read: {1}" -f $Path, $_.Exception.Message) -Advice '' -RiskTier 'AuditOnly')
    }
    $ok = ($writers.Count -eq 0)
    New-Finding -Id 'TOOL-FOLDER' -Category 'This tool' -Name $name -Severity 'Info' -Status $(if ($ok) { 'Pass' } else { 'Info' }) `
        -Observed $(if ($ok) { 'Yes' } else { 'No, it runs from a normal folder' }) -Expected 'Yes' `
        -Detail ("The tool runs from {0}. You start it as administrator, so whoever can change these files decides what runs with those rights." -f $Path) `
        -Advice $(if ($ok) { '' } else { 'Extract the zip to a folder only administrators can change, for example C:\Program Files\Win11-Security-Optimizer, and start it from there.' }) -RiskTier 'AuditOnly'
}

Register-SecurityCheck -Id 'TOOL-FOLDER' -Check { Get-ToolFolderFinding }
