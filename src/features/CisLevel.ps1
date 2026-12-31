<#
    CisLevel.ps1
    Author: Ahmad Shaukat
    Opt-in fixes that bring three settings up to what the CIS benchmark asks for,
    where the standard fix stops earlier because the full setting gets in the way
    on a home PC. They are offered one by one, never lower the score and are
    never part of "Apply Recommended Fixes".
    Dot-sourced by SecurityCore.ps1.
#>

$script:CisCategory   = 'CIS level (optional)'
$script:UacKey        = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$script:SmartScreenKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'

# The eight rules of the CIS Defender benchmark that DEF-ASR leaves out. CIS
# accepts Audit for the last three, and they are the ones that block normal work.
$script:AsrCisRules = [ordered]@{
    '7674BA52-37EB-4A4F-A9A1-F0F9A1619A2C' = 'Enabled'    # Adobe Reader starting other programs
    'D3E037E1-3EB8-44C8-A917-57927947596D' = 'Enabled'    # scripts running something they downloaded
    '75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84' = 'Enabled'    # Office injecting code into other programs
    '33DDEDF1-C6E0-47CB-833E-DE6133960387' = 'Enabled'    # restarting into Safe Mode, where Defender is off
    'B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4' = 'Enabled'    # unsigned programs on a USB stick
    '01443614-CD74-433A-B99E-2ECDC07BFC25' = 'AuditMode'  # programs few other PCs have
    '26190899-1602-49E8-8B27-EB1D0A1CE869' = 'AuditMode'  # Outlook starting other programs
    'C1DB55AB-C21A-4637-BB3F-A12568109D35' = 'AuditMode'  # programs that look like ransomware
}

function Add-OptInProperty {
    <# Marks a finding as offered one by one, with its own confirmation text. #>
    param([Parameter(Mandatory)]$Finding, [Parameter(Mandatory)][string]$ConfirmText)
    $Finding | Add-Member -NotePropertyName IndividualOnly -NotePropertyValue $true -Force
    $Finding | Add-Member -NotePropertyName ConfirmText -NotePropertyValue $ConfirmText -Force
    return $Finding
}

# ---------------------------------------------------------------- ASR-CIS
function Get-AsrRuleState {
    <# Rule GUID (upper case) = action number: 0 off, 1 block, 2 audit, 6 warn. #>
    $p = Get-MpPreference -ErrorAction Stop
    $ids = @($p.AttackSurfaceReductionRules_Ids); $acts = @($p.AttackSurfaceReductionRules_Actions)
    $out = @{}
    for ($i = 0; $i -lt $ids.Count; $i++) { if ($ids[$i] -and $i -lt $acts.Count) { $out[([string]$ids[$i]).ToUpperInvariant()] = [int]$acts[$i] } }
    return $out
}
function Get-MissingAsrRule {
    <# The rules of a list that are not on. Block also satisfies a rule that only
       has to audit, never the other way round. #>
    param([Parameter(Mandatory)][hashtable]$Current, [System.Collections.IDictionary]$Wanted = $script:AsrCisRules)
    return @($Wanted.Keys | Where-Object {
        $now = if ($Current.ContainsKey($_)) { $Current[$_] } else { 0 }
        if ($Wanted[$_] -eq 'Enabled') { $now -ne 1 } else { $now -notin @(1, 2) }
    })
}
function Get-AsrCisFinding {
    $name = 'The other eight attack surface reduction rules'
    try { $missing = @(Get-MissingAsrRule -Current (Get-AsrRuleState)) } catch {
        return (New-Finding -Id 'ASR-CIS' -Category $script:CisCategory -Name $name -Severity 'Info' -Status 'Info' -Observed 'Defender is not answering' -Expected 'Five block, three audit' `
            -Detail 'These rules belong to MS Defender. Another antivirus may be in use.' -Advice '' -RiskTier 'AuditOnly')
    }
    $ok = ($missing.Count -eq 0)
    $f = New-Finding -Id 'ASR-CIS' -Category $script:CisCategory -Name $name -Severity 'Info' -Status $(if ($ok) { 'Pass' } else { 'Info' }) `
        -Observed ("{0} of 8 on" -f (8 - $missing.Count)) -Expected 'Five block, three audit' `
        -Detail 'With the standard set these make up all 16 rules of the CIS Defender benchmark. Five block straight away. Three only write to the log, because they stop normal programs on many PCs.' `
        -Advice $(if ($ok) { '' } else { 'Optional. Add them if you have to meet the CIS benchmark.' }) -RiskTier 'Elevated' -Fixable (-not $ok)
    return (Add-OptInProperty -Finding $f -ConfirmText 'Unsigned programs on USB sticks will not start, and programs can no longer restart the PC into Safe Mode. The three audit rules block nothing; event 1122 in the Defender log shows what they would have stopped.')
}
function Add-AsrRuleTracked {
    <# Adds or updates ASR rules by merging, so rules set by the user or their
       organisation stay, and writes a rollback that restores the whole earlier
       list. Rule IDs and actions only, so nothing in it can carry code. #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Rule)
    $before = Get-AsrRuleState
    $names = @{ 0 = 'Disabled'; 1 = 'Enabled'; 2 = 'AuditMode'; 6 = 'Warn' }
    $undo = New-Object System.Collections.ArrayList
    foreach ($id in $Rule.Keys) {
        if ($before.ContainsKey($id)) {
            $was = if ($names.ContainsKey($before[$id])) { $names[$before[$id]] } else { 'Enabled' }
            [void]$undo.Add("Add-MpPreference -AttackSurfaceReductionRules_Ids '$id' -AttackSurfaceReductionRules_Actions $was -ErrorAction SilentlyContinue")
        } else { [void]$undo.Add("Remove-MpPreference -AttackSurfaceReductionRules_Ids '$id' -ErrorAction SilentlyContinue") }
    }
    Add-RollbackCommand (@($undo.ToArray()) -join "`r`n") 'Restore these attack surface reduction rules'
    foreach ($id in $Rule.Keys) { Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions $Rule[$id] -ErrorAction Stop }
}
function Invoke-AsrCisFix {
    $missing = @(Get-MissingAsrRule -Current (Get-AsrRuleState))
    if ($missing.Count -eq 0) { return }
    $rules = [ordered]@{}
    foreach ($id in $missing) { $rules[$id] = $script:AsrCisRules[$id] }
    Add-AsrRuleTracked -Rule $rules
    Add-ChangeRecord ("Added {0} attack surface reduction rule(s) from the CIS Defender benchmark" -f $missing.Count)
}
function Test-AsrCisApplied { return (@(Get-MissingAsrRule -Current (Get-AsrRuleState)).Count -eq 0) }

# ---------------------------------------------------------------- SS-BLOCK
function Test-SmartScreenBlock {
    $on = Read-RegistryValue -Path $script:SmartScreenKey -Name 'EnableSmartScreen'
    $level = Read-RegistryValue -Path $script:SmartScreenKey -Name 'ShellSmartScreenLevel'
    return ($on.Exists -and [string]$on.Value -eq '1' -and $level.Exists -and [string]$level.Value -eq 'Block')
}
function Get-SmartScreenBlockFinding {
    $name = 'SmartScreen cannot be clicked away'
    try { $ok = Test-SmartScreenBlock } catch { return (New-LogErrorFinding -Id 'SS-BLOCK' -Name $name -Message $_.Exception.Message) }
    $f = New-Finding -Id 'SS-BLOCK' -Category $script:CisCategory -Name $name -Severity 'Info' -Status $(if ($ok) { 'Pass' } else { 'Info' }) `
        -Observed $(if ($ok) { 'Blocks' } else { 'Warns, and the user can go on' }) -Expected 'Blocks' `
        -Detail 'Removes the "Run anyway" button for programs MS does not know.' `
        -Advice $(if ($ok) { '' } else { 'Optional. Good on a PC someone else uses; a nuisance if you run small or home-made tools.' }) -RiskTier 'Elevated' -Fixable (-not $ok)
    return (Add-OptInProperty -Finding $f -ConfirmText 'Downloaded programs MS does not know will be blocked, with no way to go on anyway. That can include Start.bat the next time you download this tool.')
}
function Invoke-SmartScreenBlockFix {
    if (Test-SmartScreenBlock) { return }
    Set-RegValueTracked -Path $script:SmartScreenKey -Name 'EnableSmartScreen' -Value 1 -Type DWord
    Set-RegValueTracked -Path $script:SmartScreenKey -Name 'ShellSmartScreenLevel' -Value 'Block' -Type String
}

# ---------------------------------------------------------------- UAC-ALWAYS
function Test-UacAlways {
    $r = Read-RegistryValue -Path $script:UacKey -Name 'ConsentPromptBehaviorAdmin'
    return ($r.Exists -and [string]$r.Value -in @('1', '2'))
}
function Get-UacAlwaysFinding {
    $name = 'Every administrator change asks first'
    try { $ok = Test-UacAlways } catch { return (New-LogErrorFinding -Id 'UAC-ALWAYS' -Name $name -Message $_.Exception.Message) }
    $f = New-Finding -Id 'UAC-ALWAYS' -Category $script:CisCategory -Name $name -Severity 'Info' -Status $(if ($ok) { 'Pass' } else { 'Info' }) `
        -Observed $(if ($ok) { 'Always asks' } else { 'Windows'' own programs do not ask' }) -Expected 'Always asks' `
        -Detail 'By default Windows'' own settings programs get administrator rights without a prompt. Malware uses that to get them too, without you seeing anything.' `
        -Advice $(if ($ok) { '' } else { 'Recommended if you work as an administrator. You will see a few more prompts.' }) -RiskTier 'Elevated' -Fixable (-not $ok)
    return (Add-OptInProperty -Finding $f -ConfirmText 'Windows will ask before every administrator change, its own settings pages included.')
}
function Invoke-UacAlwaysFix {
    if (Test-UacAlways) { return }
    Set-RegValueTracked -Path $script:UacKey -Name 'ConsentPromptBehaviorAdmin' -Value 2 -Type DWord
}

# ---------------------------------------------------------------- registration
Register-SecurityCheck -Id 'ASR-CIS'    -Check { Get-AsrCisFinding }            -FixAction { Invoke-AsrCisFix }            -FixTest { Test-AsrCisApplied }
Register-SecurityCheck -Id 'SS-BLOCK'   -Check { Get-SmartScreenBlockFinding }  -FixAction { Invoke-SmartScreenBlockFix }  -FixTest { Test-SmartScreenBlock }
Register-SecurityCheck -Id 'UAC-ALWAYS' -Check { Get-UacAlwaysFinding }         -FixAction { Invoke-UacAlwaysFix }         -FixTest { Test-UacAlways }
