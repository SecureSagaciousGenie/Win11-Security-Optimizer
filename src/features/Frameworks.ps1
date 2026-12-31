<#
    Frameworks.ps1
    Author: Ahmad Shaukat
    Which requirement each check supports: NIST SP 800-171 Rev 2 and Rev 3, the
    CIS benchmarks and MITRE D3FEND. This table is the only place the numbers are
    kept. docs\FRAMEWORK-MAPPING.md shows the same rows and a test compares them.
    A check that passes supports a requirement. It never proves that one is met.
    Dot-sourced by SecurityCore.ps1.
#>

# Id | Rev 2 | Rev 3 | CIS item | how close the fix is to CIS | D3FEND technique
$script:FrameworkFixRows = @(
    'DEF-RTP | 3.14.2, 3.14.5 | 03.14.02 | Defender 1.10.5 | Same effect | D3-FCR File Content Rules'
    'DEF-CLOUD | 3.14.2 | 03.14.02 | Defender 1.5.3, 1.5.4 | Same effect | D3-FHRA File Hash Reputation Analysis'
    'DEF-PUA | 3.14.2 | 03.14.02 | Defender 1.16 | Same effect | D3-EDL Executable Denylisting'
    'DEF-SIG | 3.14.4 | 03.14.02 | None | None | D3-SU Software Update'
    'DEF-ASR | 3.14.2 | 03.14.02 | Defender 1.6.1 | Weaker: 8 of the 16 rules; `ASR-CIS` adds the rest | D3-ACH Application Configuration Hardening'
    'FW-Domain | 3.13.1, 3.13.6 | 03.13.01, 03.13.06 | 9.1.1 | Same effect | D3-ITF Inbound Traffic Filtering'
    'FW-Private | 3.13.1, 3.13.6 | 03.13.01, 03.13.06 | 9.2.1 | Same effect | D3-ITF Inbound Traffic Filtering'
    'FW-Public | 3.13.1, 3.13.6 | 03.13.01, 03.13.06 | 9.3.1 | Same effect | D3-ITF Inbound Traffic Filtering'
    'SS-EXPLORER | 3.14.2 | 03.14.02 | 18.10.77.2.1 | Weaker: warns, but the user can still go on; `SS-BLOCK` stops that | D3-FHRA File Hash Reputation Analysis'
    'UAC-ENABLE | 3.1.5, 3.1.7 | 03.01.05, 03.01.07 | 2.3.17.6 | Same value | D3-UAP User Account Permissions'
    'UAC-CONSENT | 3.1.7 | 03.01.07 | 2.3.17.2 | Weaker: sets 5, CIS asks for 1 or 2; `UAC-ALWAYS` sets 2 | D3-UAP User Account Permissions'
    'UAC-SECUREDESK | 3.1.7 | 03.01.07 | 2.3.17.7 | Same value | D3-UAP User Account Permissions'
    'SMB1 | 3.4.6, 3.4.7 | 03.04.06 | 18.4.2, 18.4.3 | Same effect: removes the feature | D3-PH Platform Hardening'
    'LLMNR | 3.4.6, 3.4.7 | 03.04.06 | 18.6.4.4 | Same value | D3-PH Platform Hardening'
    'AUTORUN | 3.4.6, 3.14.2 | 03.04.06, 03.14.02 | 18.10.8.3 | Same value | D3-PH Platform Hardening'
    'ACCT-GUEST | 3.1.1, 3.5.1 | 03.01.01, 03.05.01 | 2.3.1.1 | Same value | D3-AL Account Locking'
    'WU-SVC | 3.14.1 | 03.14.01 | 18.10.94.2.1 | Weaker: turns the service back on, sets no update policy | D3-SU Software Update'
    'HVCI | 3.4.2 only | 03.04.02 only | 18.9.5.3 | Weaker: no UEFI lock, because a lock cannot be undone | D3-DLIC Driver Load Integrity Checking'
    'RDP-ENABLED | 3.1.12, 3.4.7 | 03.01.12, 03.04.06 | 18.10.57.3.2.1 (Level 2) | Same effect | D3-PH Platform Hardening'
    'RDP-NLA | 3.1.12, 3.5.2 | 03.01.12, 03.05.01 | 18.10.57.3.9.4 | Same effect | D3-AA Agent Authentication'
    'LSA-PPL | 3.4.2 only | 03.04.02 only | 18.9.27.2 | Weaker: no UEFI lock, because a lock cannot be undone | D3-KBPI Kernel-based Process Isolation'
    'WDIGEST | 3.5.10 | 03.05.07 | 18.4.7 | Same value | D3-CH Credential Hardening'
    'PSV2 | 3.4.6, 3.4.7 | 03.04.06 | None | None | D3-PH Platform Hardening'
    'NBTNS | 3.4.6, 3.4.7 | 03.04.06 | 18.6.4.2 | Same effect: off on every adapter present, CIS asks for public networks | D3-PH Platform Hardening'
    'MDNS | 3.4.6, 3.4.7 | 03.04.06 | 18.6.4.1 | Same effect | D3-PH Platform Hardening'
    'SMB-SIGN | 3.13.15 | 03.13.15 | 2.3.8.1, 2.3.9.2 | Same value | D3-MAN Message Authentication'
    'LOG-AUDIT | 3.3.1, 3.3.2 | 03.03.01, 03.03.03 | 2.3.2.1, 17.1.1 to 17.9.5 | Same value | D3-OSM Operating System Monitoring'
    'LOG-CMDLINE | 3.3.1 | 03.03.02 | 18.9.3.1 | Same value | D3-PSA Process Spawn Analysis'
    'LOG-PSBLOCK | 3.3.1 | 03.03.01 | 18.10.88.1 (Level 2) | Same value | D3-SEA Script Execution Analysis'
    'LOG-SIZE | 3.3.1 | 03.03.03 | 18.10.26.1.2, 18.10.26.2.2, 18.10.26.3.2, 18.10.26.4.2 | Same effect | D3-OSM Operating System Monitoring'
    'ASR-CIS | 3.14.2 | 03.14.02 | Defender 1.6.1 | Same effect: with `DEF-ASR`, all 16 rules | D3-ACH Application Configuration Hardening'
    'SS-BLOCK | 3.14.2 | 03.14.02 | 18.10.77.2.1 | Same value | D3-FHRA File Hash Reputation Analysis'
    'UAC-ALWAYS | 3.1.7 | 03.01.07 | 2.3.17.2 | Same value | D3-UAP User Account Permissions'
    'SYSMON | 3.3.1, 3.14.6 | 03.03.01, 03.14.06 | None | None | D3-OSM Operating System Monitoring'
)

# Checks without a fix: Id | Rev 2 | Rev 3 | CIS item | D3FEND technique
$script:FrameworkCheckRows = @(
    'BITLOCKER | 3.13.16 | 03.13.08 | BL profile, 18.10.10 | D3-DENCR Disk Encryption'
    'SECUREBOOT | 3.4.2 only | 03.04.02 only | None | D3-BA Bootloader Authentication'
    'TPM | 3.4.2 only | 03.04.02 only | None | D3-TBI TPM Boot Integrity'
    'DEF-TAMPER | 3.14.2 | 03.14.02 | None | D3-PH Platform Hardening'
    'CRED-GUARD | 3.4.2 only | 03.04.02 only | 18.9.5.5 | D3-HBPI Hardware-based Process Isolation'
    'PATCH-AGE | 3.14.1 | 03.14.01 | None | D3-SU Software Update'
)

# What each Rev 2 requirement is about, in short, for the report.
$script:RequirementTitle = [ordered]@{
    '3.1.1'   = 'Limit access to authorized users'
    '3.1.5'   = 'Least privilege'
    '3.1.7'   = 'Keep normal users away from privileged functions'
    '3.1.12'  = 'Monitor and control remote access'
    '3.3.1'   = 'Create and keep audit logs'
    '3.3.2'   = 'Trace actions to the person who took them'
    '3.4.2'   = 'Enforce security configuration settings'
    '3.4.6'   = 'Least functionality'
    '3.4.7'   = 'Turn off programs, ports and services nobody needs'
    '3.5.1'   = 'Identify users and devices'
    '3.5.2'   = 'Authenticate users and devices'
    '3.5.10'  = 'Protect stored and sent passwords'
    '3.13.1'  = 'Protect communications at the boundary'
    '3.13.6'  = 'Deny network traffic by default'
    '3.13.15' = 'Protect the authenticity of sessions'
    '3.13.16' = 'Protect CUI at rest'
    '3.14.1'  = 'Fix flaws in time'
    '3.14.2'  = 'Protect against malicious code'
    '3.14.4'  = 'Keep malware protection up to date'
    '3.14.5'  = 'Scan systems and files'
    '3.14.6'  = 'Monitor systems for attacks'
}

function Split-FrameworkCell {
    <# 'None' is an empty list, '3.4.2 only' is one number, the rest is a list. #>
    param([string]$Text)
    if ($Text -eq 'None') { return @() }
    return @($Text -split ', ' | ForEach-Object { ($_ -replace ' only$', '').Trim() })
}

$script:FrameworkMap = @{}
foreach ($row in $script:FrameworkFixRows) {
    $c = @($row -split ' \| ')
    # Every fix is a security configuration setting, so 3.4.2 always applies.
    $script:FrameworkMap[$c[0]] = [pscustomobject][ordered]@{
        Nist800171Rev2 = @(@('3.4.2') + @(Split-FrameworkCell $c[1]) | Select-Object -Unique)
        Nist800171Rev3 = @(@('03.04.02') + @(Split-FrameworkCell $c[2]) | Select-Object -Unique)
        Cis            = @(Split-FrameworkCell $c[3])
        CisMatch       = $c[4] -replace '`', ''
        D3fend         = @(Split-FrameworkCell $c[5])
    }
}
foreach ($row in $script:FrameworkCheckRows) {
    $c = @($row -split ' \| ')
    $script:FrameworkMap[$c[0]] = [pscustomobject][ordered]@{
        Nist800171Rev2 = @(Split-FrameworkCell $c[1])
        Nist800171Rev3 = @(Split-FrameworkCell $c[2])
        Cis            = @(Split-FrameworkCell $c[3])
        CisMatch       = ''
        D3fend         = @(Split-FrameworkCell $c[4])
    }
}

function Get-FrameworkReference {
    <# The references of one check, or $null when it has none. #>
    param([Parameter(Mandatory)][string]$Id)
    if ($script:FrameworkMap.ContainsKey($Id)) { return $script:FrameworkMap[$Id] }
    return $null
}

function Add-FrameworkReference {
    <# Puts a Frameworks property on every finding. $null where there is none. #>
    param([AllowEmptyCollection()][object[]]$Findings = @())
    foreach ($f in @($Findings | Where-Object { $_ })) {
        $f | Add-Member -NotePropertyName Frameworks -NotePropertyValue (Get-FrameworkReference -Id ([string]$f.Id)) -Force
    }
}

function Format-FrameworkReference {
    <# One line for the window and the report. 3.4.2 applies to every fix, so it
       is shown only where it is the only one. #>
    param([AllowNull()]$Reference)
    if (-not $Reference) { return '' }
    $nist = @($Reference.Nist800171Rev2 | Where-Object { $_ -ne '3.4.2' })
    if ($nist.Count -eq 0) { $nist = @($Reference.Nist800171Rev2) }
    $parts = @('NIST 800-171 {0}' -f ($nist -join ', '))
    if (@($Reference.Cis).Count -gt 0) { $parts += ('CIS {0}' -f (@($Reference.Cis) -join ', ')) }
    return ($parts -join ' | ')
}

function Get-RequirementSummary {
    <# Findings grouped by the Rev 2 requirement they support, in order. Info
       and Error results are listed as not checked, never as passed. #>
    param([AllowEmptyCollection()][object[]]$Findings = @())
    $out = New-Object System.Collections.ArrayList
    foreach ($req in $script:RequirementTitle.Keys) {
        $rows = @($Findings | Where-Object { $_ -and ($_.PSObject.Properties.Name -contains 'Frameworks') -and $_.Frameworks -and (@($_.Frameworks.Nist800171Rev2) -contains $req) })
        if ($rows.Count -eq 0) { continue }
        [void]$out.Add([pscustomobject][ordered]@{
            Requirement = $req
            Title       = $script:RequirementTitle[$req]
            Passed      = @($rows | Where-Object { $_.Status -eq 'Pass' }).Count
            Open        = @($rows | Where-Object { $_.Status -eq 'Fail' -or $_.Status -eq 'Warning' } | ForEach-Object { [string]$_.Name })
            NotChecked  = @($rows | Where-Object { $_.Status -eq 'Info' -or $_.Status -eq 'Error' }).Count
            Checks      = $rows.Count
        })
    }
    return @($out.ToArray())
}
