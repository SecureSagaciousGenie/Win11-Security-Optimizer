<#
    Logging.ps1
    Author: Ahmad Shaukat
    Evidence logging. These Windows settings decide whether there is anything to
    investigate after a break-in; most are off on a new PC. Checks are read-only.
    Every fix only ever turns recording on or a log size up, saves what was there
    before and adds a rollback entry.
    Dot-sourced by SecurityCore.ps1.
#>

$script:LogCategory = 'Evidence logging'
$script:CmdLineKey  = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
$script:PsLogKey    = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'

# The 27 audit settings of section 17 of the CIS Windows 11 benchmark: item,
# the part of the GUID that differs, what has to be recorded (S success,
# F failure) and the English name. The GUIDs are the same in every language.
$script:AuditSettings = @(foreach ($row in @(
    '17.1.1 923F SF Credential Validation'
    '17.2.1 9239 SF Application Group Management'
    '17.2.2 9237 S Security Group Management'
    '17.2.3 9235 SF User Account Management'
    '17.3.1 9248 S Plug and Play Events'
    '17.3.2 922B S Process Creation'
    '17.5.1 9217 F Account Lockout'
    '17.5.2 9249 S Group Membership'
    '17.5.3 9216 S Logoff'
    '17.5.4 9215 SF Logon'
    '17.5.5 921C SF Other Logon/Logoff Events'
    '17.5.6 921B S Special Logon'
    '17.6.1 9244 F Detailed File Share'
    '17.6.2 9224 SF File Share'
    '17.6.3 9227 SF Other Object Access Events'
    '17.6.4 9245 SF Removable Storage'
    '17.7.1 922F S Audit Policy Change'
    '17.7.2 9230 S Authentication Policy Change'
    '17.7.3 9231 S Authorization Policy Change'
    '17.7.4 9232 SF MPSSVC Rule-Level Policy Change'
    '17.7.5 9234 F Other Policy Change Events'
    '17.8.1 9228 S Sensitive Privilege Use'
    '17.9.1 9213 SF IPsec Driver'
    '17.9.2 9214 SF Other System Events'
    '17.9.3 9210 S Security State Change'
    '17.9.4 9211 S Security System Extension'
    '17.9.5 9212 SF System Integrity'
)) {
    $p = $row -split ' ', 4
    [pscustomobject]@{
        Cis  = $p[0]
        Guid = ('0CCE{0}-69AE-11D9-BED3-505054503030' -f $p[1])
        Want = $(if ($p[2] -eq 'SF') { 3 } elseif ($p[2] -eq 'F') { 2 } else { 1 })
        Name = $p[3]
    }
})

# Smallest size each log should be allowed to grow to, in bytes. The first four
# are the CIS sizes. The PowerShell log has no CIS item; its default of 15 MB
# holds very little once whole scripts are recorded in it.
$script:LogSizes = [ordered]@{
    'Security'    = 201326592
    'Application' = 33554432
    'Setup'       = 33554432
    'System'      = 33554432
    'Microsoft-Windows-PowerShell/Operational' = 134217728
}

function New-LogErrorFinding {
    param([string]$Id, [string]$Name, [string]$Message, [string]$Tier = 'Elevated')
    New-Finding -Id $Id -Category $script:LogCategory -Name $Name -Severity 'Info' -Status 'Error' -Observed 'Could not read' -Expected '' `
        -Detail ("This check could not run: {0}" -f $Message) -Advice 'Re-run as Administrator. If it keeps failing, note it as a tool issue.' -RiskTier $Tier
}
function New-LogAdminFinding {
    param([string]$Id, [string]$Name, [string]$Expected, [string]$Tier = 'Elevated')
    New-Finding -Id $Id -Category $script:LogCategory -Name $Name -Severity 'Info' -Status 'Info' -Observed 'Needs administrator to read' -Expected $Expected `
        -Detail 'Windows shows this setting only to administrators.' -Advice 'Relaunch via Start.bat to include this check.' -RiskTier $Tier
}

# ---------------------------------------------------------------- LOG-AUDIT
function Get-AuditPolicy {
    <# Subcategory GUID = 0 nothing, 1 success, 2 failure, 3 both. Read from the
       backup format of auditpol, because that holds numbers; its normal output
       is translated into the language of Windows. Throws when unreadable. #>
    $file = Join-Path ([System.IO.Path]::GetTempPath()) ('w11so-audit-{0}.csv' -f [guid]::NewGuid().ToString('N'))
    try {
        $r = Invoke-NativeCommand -FilePath 'auditpol.exe' -ArgumentList @('/backup', ('/file:{0}' -f $file))
        if ($r.ExitCode -ne 0) { throw ("auditpol ended with code {0}: {1}" -f $r.ExitCode, $r.Output) }
        $table = @{}
        foreach ($line in @(Get-Content -LiteralPath $file)) {
            if ($line -match '\{([0-9A-Fa-f-]{36})\}.*,([0-3])\s*$') { $table[$Matches[1].ToUpperInvariant()] = [int]$Matches[2] }
        }
        if ($table.Count -eq 0) { throw 'auditpol returned no settings.' }
        return $table
    } finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
}
function Get-MissingAuditSetting {
    <# The settings of the list that record less than they should. A setting this
       Windows does not have is left out. #>
    param([Parameter(Mandatory)][hashtable]$Current)
    return @($script:AuditSettings | Where-Object { $Current.ContainsKey($_.Guid) -and (([int]$Current[$_.Guid] -band $_.Want) -ne $_.Want) })
}
function Get-AuditArgument {
    param([Parameter(Mandatory)][string]$Guid, [Parameter(Mandatory)][int]$Value)
    return @('/set', ('/subcategory:{{{0}}}' -f $Guid),
        ('/success:{0}' -f $(if ($Value -band 1) { 'enable' } else { 'disable' })),
        ('/failure:{0}' -f $(if ($Value -band 2) { 'enable' } else { 'disable' })))
}
function Test-AuditOverride {
    <# Without this value the old, coarse audit policy can switch the settings
       above off again (CIS 2.3.2.1). #>
    $r = Read-RegistryValue -Path $script:LsaKey -Name 'SCENoApplyLegacyAuditPolicy'
    return ($r.Exists -and [string]$r.Value -eq '1')
}
function Get-LogAuditFinding {
    $name = 'Windows records sign-ins, programs and account changes'
    $want = 'All {0} audit settings on' -f $script:AuditSettings.Count
    if (-not (Test-IsAdmin)) { return (New-LogAdminFinding -Id 'LOG-AUDIT' -Name $name -Expected $want) }
    try { $now = Get-AuditPolicy; $override = Test-AuditOverride } catch { return (New-LogErrorFinding -Id 'LOG-AUDIT' -Name $name -Message $_.Exception.Message) }
    $missing = @(Get-MissingAuditSetting -Current $now)
    $ok = ($missing.Count -eq 0) -and $override
    $on = $script:AuditSettings.Count - $missing.Count
    $advice = ''
    if (-not $ok) {
        $advice = 'Turn them on. The Security log fills faster, so give it more room too. On a work PC, group policy can set them back.'
        if ($missing.Count -gt 0) { $advice += ' Missing: {0}.' -f (@($missing | ForEach-Object { $_.Name }) -join ', ') }
    }
    New-Finding -Id 'LOG-AUDIT' -Category $script:LogCategory -Name $name -Severity 'Medium' -Status $(if ($ok) { 'Pass' } else { 'Warning' }) `
        -Observed ("{0} of {1} on{2}" -f $on, $script:AuditSettings.Count, $(if ($override) { '' } else { ', old policy can override' })) -Expected $want `
        -Detail 'These settings decide what the Security log records. Without them there is no trace of which programs ran, who signed in or which accounts were changed.' `
        -Advice $advice -RiskTier 'Elevated' -Fixable (-not $ok)
}
function Invoke-LogAuditFix {
    $now = Get-AuditPolicy
    $missing = @(Get-MissingAuditSetting -Current $now)
    foreach ($s in $missing) {
        $old = [int]$now[$s.Guid]
        # Add what is missing. Never switch off something that is recorded today.
        $r = Invoke-NativeCommand -FilePath 'auditpol.exe' -ArgumentList (Get-AuditArgument -Guid $s.Guid -Value ($old -bor $s.Want))
        if ($r.ExitCode -ne 0) { throw ("auditpol could not change {0} (code {1}): {2}" -f $s.Name, $r.ExitCode, $r.Output) }
        $undo = @(Get-AuditArgument -Guid $s.Guid -Value $old | ForEach-Object { "'{0}'" -f $_ }) -join ' '
        Add-RollbackCommand ("& auditpol.exe {0} | Out-Null" -f $undo) ('Restore the audit setting {0}' -f $s.Name)
    }
    if (-not (Test-AuditOverride)) { Set-RegValueTracked -Path $script:LsaKey -Name 'SCENoApplyLegacyAuditPolicy' -Value 1 -Type DWord }
    if ($missing.Count -gt 0) { Add-ChangeRecord ("Turned on {0} audit setting(s): {1}" -f $missing.Count, (@($missing | ForEach-Object { $_.Name }) -join ', ')) }
}
function Test-LogAuditApplied {
    return ((@(Get-MissingAuditSetting -Current (Get-AuditPolicy)).Count -eq 0) -and (Test-AuditOverride))
}

# ---------------------------------------------------------------- LOG-CMDLINE
function Get-LogCmdLineFinding {
    $name = 'The log shows what each program was told to do'
    try { $r = Read-RegistryValue -Path $script:CmdLineKey -Name 'ProcessCreationIncludeCmdLine_Enabled' } catch { return (New-LogErrorFinding -Id 'LOG-CMDLINE' -Name $name -Message $_.Exception.Message) }
    $ok = ($r.Exists -and [string]$r.Value -eq '1')
    New-Finding -Id 'LOG-CMDLINE' -Category $script:LogCategory -Name $name -Severity 'Medium' -Status $(if ($ok) { 'Pass' } else { 'Warning' }) `
        -Observed $(if ($ok) { 'Command lines recorded' } else { 'Program names only' }) -Expected 'Command lines recorded' `
        -Detail 'Event 4688 says that PowerShell started. With this on it also says with which command, which is usually the difference between a guess and an answer.' `
        -Advice $(if ($ok) { '' } else { 'Turn it on together with the audit settings. A password typed into a command ends up in the Security log, which only administrators can read.' }) `
        -RiskTier 'Elevated' -Fixable (-not $ok)
}
function Test-LogCmdLineApplied {
    $r = Read-RegistryValue -Path $script:CmdLineKey -Name 'ProcessCreationIncludeCmdLine_Enabled'
    return ($r.Exists -and [string]$r.Value -eq '1')
}
function Invoke-LogCmdLineFix {
    if (Test-LogCmdLineApplied) { return }
    Set-RegValueTracked -Path $script:CmdLineKey -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -Type DWord
}

# ---------------------------------------------------------------- LOG-PSBLOCK
function Get-LogPsBlockFinding {
    $name = 'PowerShell records the scripts it runs'
    try { $r = Read-RegistryValue -Path $script:PsLogKey -Name 'EnableScriptBlockLogging' } catch { return (New-LogErrorFinding -Id 'LOG-PSBLOCK' -Name $name -Message $_.Exception.Message) }
    $ok = ($r.Exists -and [string]$r.Value -eq '1')
    New-Finding -Id 'LOG-PSBLOCK' -Category $script:LogCategory -Name $name -Severity 'Medium' -Status $(if ($ok) { 'Pass' } else { 'Warning' }) `
        -Observed $(if ($ok) { 'On' } elseif ($r.Exists) { 'Off' } else { 'Not set (only scripts Windows finds suspicious)' }) -Expected 'On' `
        -Detail 'Records the text of every script after PowerShell has unpacked it, so a script that hid what it does is still readable in the log (event 4104).' `
        -Advice $(if ($ok) { '' } else { 'Turn it on. A password written inside a script ends up in the PowerShell log.' }) -RiskTier 'Elevated' -Fixable (-not $ok)
}
function Test-LogPsBlockApplied {
    $r = Read-RegistryValue -Path $script:PsLogKey -Name 'EnableScriptBlockLogging'
    return ($r.Exists -and [string]$r.Value -eq '1')
}
function Invoke-LogPsBlockFix {
    if (Test-LogPsBlockApplied) { return }
    Set-RegValueTracked -Path $script:PsLogKey -Name 'EnableScriptBlockLogging' -Value 1 -Type DWord
}

# ---------------------------------------------------------------- LOG-SIZE
function Get-SmallLog {
    <# Logs that may not grow to the size in the list: Name, Size, Want. #>
    $out = New-Object System.Collections.ArrayList
    foreach ($name in $script:LogSizes.Keys) {
        $size = [int64](Get-WinEvent -ListLog $name -ErrorAction Stop).MaximumSizeInBytes
        if ($size -lt $script:LogSizes[$name]) { [void]$out.Add([pscustomobject]@{ Name = $name; Size = $size; Want = [int64]$script:LogSizes[$name] }) }
    }
    return @($out.ToArray())
}
function Get-LogSizeFinding {
    $name = 'Event logs are large enough to keep evidence'
    $want = 'Security 192 MB, the others 32 to 128 MB'
    if (-not (Test-IsAdmin)) { return (New-LogAdminFinding -Id 'LOG-SIZE' -Name $name -Expected $want -Tier 'Safe') }
    try { $small = @(Get-SmallLog) } catch { return (New-LogErrorFinding -Id 'LOG-SIZE' -Name $name -Message $_.Exception.Message -Tier 'Safe') }
    $ok = ($small.Count -eq 0)
    New-Finding -Id 'LOG-SIZE' -Category $script:LogCategory -Name $name -Severity 'Low' -Status $(if ($ok) { 'Pass' } else { 'Warning' }) `
        -Observed $(if ($ok) { 'Large enough' } else { @($small | ForEach-Object { '{0} {1:N0} MB' -f ($_.Name -replace '^Microsoft-Windows-|/Operational$', ''), ($_.Size / 1MB) }) -join ', ' }) -Expected $want `
        -Detail 'A full log overwrites its oldest events. With the default size, a busy PC can lose the start of an attack within a day.' `
        -Advice $(if ($ok) { '' } else { 'Let these logs grow. They use up to about 420 MB of disk together.' }) -RiskTier 'Safe' -Fixable (-not $ok)
}
function Invoke-LogSizeFix {
    foreach ($log in @(Get-SmallLog)) {
        $r = Invoke-NativeCommand -FilePath 'wevtutil.exe' -ArgumentList @('sl', $log.Name, ('/ms:{0}' -f $log.Want))
        if ($r.ExitCode -ne 0) { throw ("wevtutil could not resize {0} (code {1}): {2}" -f $log.Name, $r.ExitCode, $r.Output) }
        Add-RollbackCommand ("& wevtutil.exe sl '{0}' '/ms:{1}'" -f $log.Name, $log.Size) ('Restore the size of the {0} log' -f $log.Name)
        Add-ChangeRecord ("Raised the {0} log from {1:N0} to {2:N0} MB" -f $log.Name, ($log.Size / 1MB), ($log.Want / 1MB))
    }
}
function Test-LogSizeApplied { return (@(Get-SmallLog).Count -eq 0) }

# ---------------------------------------------------------------- registration
Register-SecurityCheck -Id 'LOG-AUDIT'   -Check { Get-LogAuditFinding }   -FixAction { Invoke-LogAuditFix }   -FixTest { Test-LogAuditApplied }
Register-SecurityCheck -Id 'LOG-CMDLINE' -Check { Get-LogCmdLineFinding } -FixAction { Invoke-LogCmdLineFix } -FixTest { Test-LogCmdLineApplied }
Register-SecurityCheck -Id 'LOG-PSBLOCK' -Check { Get-LogPsBlockFinding } -FixAction { Invoke-LogPsBlockFix } -FixTest { Test-LogPsBlockApplied }
Register-SecurityCheck -Id 'LOG-SIZE'    -Check { Get-LogSizeFinding }    -FixAction { Invoke-LogSizeFix }    -FixTest { Test-LogSizeApplied }
