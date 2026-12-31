<#
    Logging.Tests.ps1
    Author: Ahmad Shaukat
    Tests for src/features/Logging.ps1 and src/features/CisLevel.ps1: pass, open
    and unreadable for every check; apply, idempotence and rollback for every fix.
#>

Describe 'Evidence logging and CIS level' {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'TestSetup.ps1')
        function New-RegRead { param([bool]$Exists, $Value) [pscustomobject]@{ Exists = $Exists; Value = $Value } }
        function Get-RollbackText { return ($script:Core.Rollback.ToArray() -join "`r`n") }
        function New-AuditTable {
            <# Every listed setting at one value. #>
            param([int]$Value)
            $t = @{}; foreach ($s in $script:AuditSettings) { $t[$s.Guid] = $Value }; return $t
        }
        function New-DefenderState {
            param([hashtable]$Rule)
            $p = New-Object W11SOTest.FakeMpPreference
            $p.AttackSurfaceReductionRules_Ids = [string[]]@($Rule.Keys)
            $p.AttackSurfaceReductionRules_Actions = [byte[]]@($Rule.Keys | ForEach-Object { $Rule[$_] })
            return $p
        }
    }
    AfterAll { $script:Core.Rollback.Clear(); Restore-TestEnvironment }
    BeforeEach {
        Set-StrictMode -Version 2.0
        $script:Core.Rollback.Clear(); $script:Core.Changes.Clear(); $script:Core.Backups.Clear()
        Mock Test-IsAdmin { $true }
        # Remembers registry writes, so a check sees what a fix wrote.
        $script:Reg = @{}
        Mock Read-RegistryValue { $k = "$Path|$Name"; if ($script:Reg.ContainsKey($k)) { New-RegRead $true $script:Reg[$k] } else { New-RegRead $false $null } }
        Mock Backup-RegValue { $k = "$Path|$Name"; Add-RollbackCommand ("# back to {0}" -f $(if ($script:Reg.ContainsKey($k)) { $script:Reg[$k] } else { 'absent' })) }
        Mock Test-Path { $true } -ParameterFilter { $Path -like 'HKLM:*' }
        Mock New-ItemProperty { $script:Reg["$Path|$Name"] = $Value }
    }

    Describe 'Registration' {
        It '<_> has a check, a fix and a test' -ForEach @('LOG-AUDIT', 'LOG-CMDLINE', 'LOG-PSBLOCK', 'LOG-SIZE', 'ASR-CIS', 'SS-BLOCK', 'UAC-ALWAYS') {
            $script:ExtraSecurityChecks.Contains($_) | Should -BeTrue
            $script:ExtraFixActions.ContainsKey($_) | Should -BeTrue
            $script:ExtraFixTests.ContainsKey($_) | Should -BeTrue
        }
    }

    Describe 'LOG-AUDIT' {
        It 'lists the 27 settings of CIS section 17, each once' {
            $script:AuditSettings.Count | Should -Be 27
            @($script:AuditSettings.Guid | Sort-Object -Unique).Count | Should -Be 27
            @($script:AuditSettings.Cis | Sort-Object -Unique).Count | Should -Be 27
            @($script:AuditSettings | Where-Object { $_.Guid -notmatch '^0CCE92[0-9A-F]{2}-69AE-11D9-BED3-505054503030$' -or $_.Want -notin 1, 2, 3 }) | Should -BeNullOrEmpty
        }
        It 'reads numbers, not translated words, from the backup format' {
            Mock Invoke-NativeCommand {
                $file = ($ArgumentList[1] -replace '^/file:', '')
                Set-Content -LiteralPath $file -Value @(
                    'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value'
                    'PC,System,Prozesserstellung,{0cce922b-69ae-11d9-bed3-505054503030},Erfolg und Fehler,,3'
                    'PC,System,Anmelden,{0CCE9215-69AE-11D9-BED3-505054503030},Keine,,0'
                    'PC,,Option:CrashOnAuditFail,,Deaktiviert,,0')
                [pscustomobject]@{ ExitCode = 0; Output = '' }
            }
            $t = Get-AuditPolicy
            $t.Count | Should -Be 2
            $t['0CCE922B-69AE-11D9-BED3-505054503030'] | Should -Be 3
            $t['0CCE9215-69AE-11D9-BED3-505054503030'] | Should -Be 0
        }
        It 'passes when everything is recorded, warns and names what is missing' {
            $script:Reg["$($script:LsaKey)|SCENoApplyLegacyAuditPolicy"] = 1
            Mock Get-AuditPolicy { New-AuditTable 3 }
            (Get-LogAuditFinding).Status | Should -Be 'Pass'
            Mock Get-AuditPolicy { $t = New-AuditTable 3; $t['0CCE922B-69AE-11D9-BED3-505054503030'] = 2; $t }
            $f = Get-LogAuditFinding
            $f.Status | Should -Be 'Warning'
            $f.Observed | Should -Be '26 of 27 on'
            $f.Advice | Should -Match 'Missing: Process Creation\.'
        }
        It 'is only read as administrator, and says so' {
            Mock Test-IsAdmin { $false }
            Mock Get-AuditPolicy { throw 'must not be called' }
            $f = Get-LogAuditFinding
            $f.Status | Should -Be 'Info'
            $f.Fixable | Should -BeFalse
        }
        It 'reports Error when auditpol fails' {
            Mock Get-AuditPolicy { throw 'auditpol ended with code 1314' }
            (Get-LogAuditFinding).Status | Should -Be 'Error'
        }
        It 'adds what is missing, keeps what is recorded, and the rollback puts both back' {
            $script:Audit = New-AuditTable 0
            $logon = '0CCE9215-69AE-11D9-BED3-505054503030'; $lockout = '0CCE9217-69AE-11D9-BED3-505054503030'
            $script:Audit[$logon] = 1      # success only; both are wanted
            $script:Audit[$lockout] = 1    # success only; failure is wanted and success must stay
            Mock Get-AuditPolicy { $script:Audit }
            Mock Invoke-NativeCommand {
                if ($ArgumentList[1] -match '\{(.+)\}') { $script:Audit[$Matches[1]] = $(if ($ArgumentList[2] -like '*enable') { 1 } else { 0 }) + $(if ($ArgumentList[3] -like '*enable') { 2 } else { 0 }) }
                [pscustomobject]@{ ExitCode = 0; Output = '' }
            }
            Invoke-LogAuditFix
            Test-LogAuditApplied | Should -BeTrue
            $script:Audit[$lockout] | Should -Be 3
            $text = Get-RollbackText
            $text | Should -Match ([regex]::Escape("& auditpol.exe '/set' '/subcategory:{$logon}' '/success:enable' '/failure:disable' | Out-Null"))
            $n = $script:Core.Rollback.Count
            Invoke-LogAuditFix
            $script:Core.Rollback.Count | Should -Be $n
        }
        It 'leaves out a setting this Windows does not have' {
            $t = New-AuditTable 3; $t.Remove('0CCE9249-69AE-11D9-BED3-505054503030')
            @(Get-MissingAuditSetting -Current $t) | Should -BeNullOrEmpty
        }
        It 'stops with the reason when auditpol refuses' {
            Mock Get-AuditPolicy { New-AuditTable 0 }
            Mock Invoke-NativeCommand { [pscustomobject]@{ ExitCode = 5; Output = 'Access is denied.' } }
            { Invoke-LogAuditFix } | Should -Throw '*Credential Validation*Access is denied*'
        }
    }

    Describe '<Id>' -ForEach @(
        @{ Id = 'LOG-CMDLINE'; Writes = @('ProcessCreationIncludeCmdLine_Enabled=1') }
        @{ Id = 'LOG-PSBLOCK'; Writes = @('EnableScriptBlockLogging=1') }
        @{ Id = 'SS-BLOCK'; Writes = @('EnableSmartScreen=1', 'ShellSmartScreenLevel=Block') }
        @{ Id = 'UAC-ALWAYS'; Writes = @('ConsentPromptBehaviorAdmin=2') }
    ) {
        It 'offers the fix, writes only its own values, passes afterwards and is idempotent' {
            $f = @(& $script:ExtraSecurityChecks[$Id])[0]
            $f.Status | Should -Not -Be 'Pass'
            $f.Fixable | Should -BeTrue
            & $script:ExtraFixActions[$Id]
            @($script:Reg.Keys | ForEach-Object { '{0}={1}' -f ($_ -split '\|')[-1], $script:Reg[$_] } | Sort-Object) | Should -Be $Writes
            (& $script:ExtraFixTests[$Id]) | Should -BeTrue
            (@(& $script:ExtraSecurityChecks[$Id])[0]).Status | Should -Be 'Pass'
            $n = $script:Core.Rollback.Count
            $n | Should -Be $Writes.Count
            & $script:ExtraFixActions[$Id]
            $script:Core.Rollback.Count | Should -Be $n
        }
        It 'reports Error when unreadable' {
            Mock Read-RegistryValue { throw 'Access denied' }
            (@(& $script:ExtraSecurityChecks[$Id])[0]).Status | Should -Be 'Error'
        }
    }

    Describe 'UAC-ALWAYS keeps the stricter setting' {
        It 'passes for 1, which asks for a password' {
            $script:Reg["$($script:UacKey)|ConsentPromptBehaviorAdmin"] = 1
            (Get-UacAlwaysFinding).Status | Should -Be 'Pass'
            Invoke-UacAlwaysFix
            $script:Reg["$($script:UacKey)|ConsentPromptBehaviorAdmin"] | Should -Be 1
        }
    }

    Describe 'LOG-SIZE' {
        BeforeEach {
            $script:Size = @{}; foreach ($n in $script:LogSizes.Keys) { $script:Size[$n] = [int64]20971520 }
            Mock Get-WinEvent { [pscustomobject]@{ MaximumSizeInBytes = $script:Size[[string]$ListLog[0]] } }
            Mock Invoke-NativeCommand { $script:Size[$ArgumentList[1]] = [int64]($ArgumentList[2] -replace '^/ms:', ''); [pscustomobject]@{ ExitCode = 0; Output = '' } } -ParameterFilter { $FilePath -eq 'wevtutil.exe' }
        }
        It 'raises small logs, leaves a larger one alone and can be undone' {
            $script:Size['Security'] = [int64]1GB
            (Get-LogSizeFinding).Status | Should -Be 'Warning'
            Invoke-LogSizeFix
            $script:Size['Security'] | Should -Be 1GB
            $script:Size['System'] | Should -Be 33554432
            Test-LogSizeApplied | Should -BeTrue
            Get-RollbackText | Should -Match ([regex]::Escape("& wevtutil.exe sl 'System' '/ms:20971520'"))
            Get-RollbackText | Should -Not -Match "'Security'"
            $n = $script:Core.Rollback.Count; Invoke-LogSizeFix; $script:Core.Rollback.Count | Should -Be $n
        }
        It 'uses the CIS sizes for the four logs CIS lists' {
            $script:LogSizes['Security'] | Should -Be (196608 * 1KB)
            foreach ($n in 'Application', 'Setup', 'System') { $script:LogSizes[$n] | Should -Be (32768 * 1KB) }
        }
    }

    Describe 'ASR-CIS' {
        It 'covers, together with DEF-ASR, 16 different rules' {
            $core = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'src/SecurityCore.ps1') -Raw
            $body = $core.Substring($core.IndexOf("'DEF-ASR'   { return {")); $body = $body.Substring(0, $body.IndexOf('Select-Object -Unique'))
            $base = @([regex]::Matches($body, "'([0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12})'") | ForEach-Object { $_.Groups[1].Value })
            $base.Count | Should -Be 8
            @(@($base) + @($script:AsrCisRules.Keys) | Sort-Object -Unique).Count | Should -Be 16
        }
        It 'accepts Block where CIS asks for Audit, but not the other way round' {
            $block = @($script:AsrCisRules.Keys | Where-Object { $script:AsrCisRules[$_] -eq 'Enabled' }); $audit = @($script:AsrCisRules.Keys | Where-Object { $script:AsrCisRules[$_] -eq 'AuditMode' })
            $block.Count | Should -Be 5; $audit.Count | Should -Be 3
            $all = @{}; foreach ($i in $script:AsrCisRules.Keys) { $all[$i] = 1 }
            @(Get-MissingAsrRule -Current $all) | Should -BeNullOrEmpty
            foreach ($i in $script:AsrCisRules.Keys) { $all[$i] = 2 }
            @(Get-MissingAsrRule -Current $all) | Should -Be $block
        }
        It 'merges, and the rollback removes new rules and restores changed ones' {
            $script:Rules = @{ '7674BA52-37EB-4A4F-A9A1-F0F9A1619A2C' = 2; 'D4F940AB-401B-4EFC-AADC-AD5F3C50688A' = 1 }
            Mock Get-MpPreference { New-DefenderState $script:Rules }
            Mock Add-MpPreference { $script:Rules[[string]$AttackSurfaceReductionRules_Ids[0]] = $(if ([string]$AttackSurfaceReductionRules_Actions[0] -eq 'AuditMode') { 2 } else { 1 }) }
            Invoke-AsrCisFix
            Test-AsrCisApplied | Should -BeTrue
            $script:Rules['D4F940AB-401B-4EFC-AADC-AD5F3C50688A'] | Should -Be 1
            $text = Get-RollbackText
            $text | Should -Match "Add-MpPreference -AttackSurfaceReductionRules_Ids '7674BA52-37EB-4A4F-A9A1-F0F9A1619A2C' -AttackSurfaceReductionRules_Actions AuditMode"
            ([regex]::Matches($text, 'Remove-MpPreference')).Count | Should -Be 7
            $text | Should -Not -Match 'D4F940AB'
            $n = $script:Core.Rollback.Count; Invoke-AsrCisFix; $script:Core.Rollback.Count | Should -Be $n
        }
        It 'offers nothing when Defender does not answer' {
            Mock Get-MpPreference { throw 'not running' }
            $f = Get-AsrCisFinding
            $f.Status | Should -Be 'Info'
            $f.Fixable | Should -BeFalse
        }
    }

    Describe 'Optional fixes' {
        It '<_> is never in a bulk apply, never lowers the score and explains itself first' -ForEach @('ASR-CIS', 'SS-BLOCK', 'UAC-ALWAYS') {
            Mock Get-MpPreference { New-DefenderState @{} }
            $f = @(& $script:ExtraSecurityChecks[$_])[0]
            $f.IndividualOnly | Should -BeTrue
            $f.ConfirmText.Length | Should -BeGreaterThan 40
            (Get-SecurityScore @($f)).Score | Should -Be 100
        }
    }
}
