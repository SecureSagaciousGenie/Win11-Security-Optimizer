<#
    Undo.Tests.ps1
    Author: Ahmad Shaukat
    Every fix puts back exactly what it found. The tests keep a small PC in
    memory, apply a fix, run the undo step the tool wrote and compare. A fix that
    is already in place must change nothing and write no undo step: an undo step
    for a change that was never made could leave the PC weaker than it was.
#>
BeforeDiscovery {
    $script:OnWindows = ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)
}

Describe 'Undo' {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'TestSetup.ps1')
        Mock Test-IsAdmin { $true }
        Mock Save-RollbackArtifacts { }
        # The firewall answers with a value of this shape, not with text.
        if (-not ('W11SOTest.GpoBoolean' -as [type])) { Add-Type -TypeDefinition 'namespace W11SOTest { public enum GpoBoolean { False = 0, True = 1, NotConfigured = 2 } }' }
        $script:Names = @{
            MAPSReporting        = @{ Disabled = 0; Basic = 1; Advanced = 2 }
            SubmitSamplesConsent = @{ AlwaysPrompt = 0; SendSafeSamples = 1; NeverSend = 2; SendAllSamples = 3 }
            PUAProtection        = @{ Disabled = 0; Enabled = 1; AuditMode = 2 }
        }
        function Set-PcDefender {
            <# The stand-in takes every argument as text, the real command by name. #>
            param($Bound)
            $given = @{}
            if ($Bound.ContainsKey('Rest')) { $r = @($Bound['Rest']); for ($i = 0; $i + 1 -lt $r.Count; $i += 2) { $given[([string]$r[$i]).Trim('-', ':')] = $r[$i + 1] } }
            else { foreach ($k in $Bound.Keys) { $given[$k] = $Bound[$k] } }
            foreach ($k in @('MAPSReporting', 'SubmitSamplesConsent', 'PUAProtection')) {
                if ($given.ContainsKey($k)) { $script:Pc[$k] = $(if ($script:Names[$k].ContainsKey([string]$given[$k])) { $script:Names[$k][[string]$given[$k]] } else { [int]$given[$k] }) }
            }
            if ($given.ContainsKey('DisableRealtimeMonitoring')) { $script:Pc.DisableRealtimeMonitoring = ([string]$given['DisableRealtimeMonitoring'] -eq 'True') }
        }
        function New-DefenderView {
            $p = New-Object W11SOTest.FakeMpPreference
            foreach ($k in @('MAPSReporting', 'SubmitSamplesConsent', 'PUAProtection', 'DisableRealtimeMonitoring')) { $p | Add-Member -NotePropertyName $k -NotePropertyValue $script:Pc[$k] }
            $p.AttackSurfaceReductionRules_Ids = [string[]]@($script:Pc.Asr.Keys | Sort-Object)
            $p.AttackSurfaceReductionRules_Actions = [byte[]]@($p.AttackSurfaceReductionRules_Ids | ForEach-Object { $script:Pc.Asr[$_] })
            return $p
        }
        if (-not (Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue)) { function Get-NetFirewallProfile { [CmdletBinding()] param([string[]]$Profile) } }
        if (-not (Get-Command Set-NetFirewallProfile -ErrorAction SilentlyContinue)) { function Set-NetFirewallProfile { [CmdletBinding()] param([string[]]$Profile, [string]$Enabled) } }
        if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) { function Get-MpComputerStatus { [CmdletBinding()] param() } }
        if (-not (Get-Command Get-Service -ErrorAction SilentlyContinue)) { function Get-Service { [CmdletBinding()] param([string]$Name) } }
        if (-not (Get-Command Set-Service -ErrorAction SilentlyContinue)) { function Set-Service { [CmdletBinding()] param([string]$Name, [string]$StartupType) } }
        $script:AsrNames = @{ Disabled = 0; Enabled = 1; AuditMode = 2; Warn = 6 }
        Mock Get-MpPreference { New-DefenderView }
        Mock Set-MpPreference { Set-PcDefender $PesterBoundParameters }
        Mock Add-MpPreference { $script:Pc.Asr[([string]@($AttackSurfaceReductionRules_Ids)[0]).ToUpperInvariant()] = $script:AsrNames[[string]@($AttackSurfaceReductionRules_Actions)[0]] }
        Mock Remove-MpPreference { $script:Pc.Asr.Remove(([string]@($AttackSurfaceReductionRules_Ids)[0]).ToUpperInvariant()) }
        Mock Get-MpComputerStatus { [pscustomobject]@{ RealTimeProtectionEnabled = (-not $script:Pc.DisableRealtimeMonitoring) } }
        # Windows calls the parameter Name and accepts Profile for it.
        function Get-ProfileName { param($Bound) return [string]@(@($Bound['Profile']) + @($Bound['Name']) | Where-Object { $_ })[0] }
        Mock Get-NetFirewallProfile { $n = Get-ProfileName $PesterBoundParameters; [pscustomobject]@{ Name = $n; Enabled = [W11SOTest.GpoBoolean]$script:Pc.Firewall[$n] } }
        Mock Set-NetFirewallProfile { $script:Pc.Firewall[(Get-ProfileName $PesterBoundParameters)] = [string]$Enabled }
        Mock Get-WindowsOptionalFeature { [pscustomobject]@{ State = $script:Pc.Smb1 } }
        Mock Disable-WindowsOptionalFeature { $script:Pc.Smb1 = 'Disabled' }
        Mock Enable-WindowsOptionalFeature { $script:Pc.Smb1 = 'Enabled' }
        Mock Get-Service { [pscustomobject]@{ Name = 'wuauserv'; StartType = $script:Pc.Update } }
        Mock Set-Service { $script:Pc.Update = [string]$StartupType }
        function Get-PcText {
            $p = $script:Pc
            return (@(
                "rtp-off=$($p.DisableRealtimeMonitoring) maps=$($p.MAPSReporting) send=$($p.SubmitSamplesConsent) pua=$($p.PUAProtection) smb1=$($p.Smb1) update=$($p.Update)"
                "domain=$($p.Firewall.Domain) private=$($p.Firewall.Private) public=$($p.Firewall.Public)"
                (@($p.Asr.Keys | Sort-Object | ForEach-Object { '{0}={1}' -f $_, $p.Asr[$_] }) -join ' ')
            ) -join "`n")
        }
        function Invoke-Undo {
            $steps = $script:Core.Rollback.ToArray(); [array]::Reverse($steps)
            . ([scriptblock]::Create($steps -join "`r`n"))
        }
    }
    AfterAll { Restore-TestEnvironment }
    BeforeEach {
        Set-StrictMode -Version 2.0
        $script:Core.Rollback.Clear(); $script:Core.Changes.Clear(); $script:Core.Backups.Clear()
        # A PC with everything switched off, one ASR rule in audit and one of the owner's own.
        $script:Pc = @{
            DisableRealtimeMonitoring = $true; MAPSReporting = 0; SubmitSamplesConsent = 2; PUAProtection = 0; Smb1 = 'Enabled'; Update = 'Disabled'
            Firewall = @{ Domain = 'False'; Private = 'False'; Public = 'False' }
            Asr = @{ 'D4F940AB-401B-4EFC-AADC-AD5F3C50688A' = 2; '01443614-CD74-433A-B99E-2ECDC07BFC25' = 6 }
        }
    }

    It '<Id> is applied, checked and undone to exactly what was there' -ForEach @(
        @{ Id = 'DEF-RTP' }, @{ Id = 'DEF-CLOUD' }, @{ Id = 'DEF-PUA' }, @{ Id = 'DEF-ASR' }, @{ Id = 'FW-Domain' }, @{ Id = 'FW-Private' }, @{ Id = 'FW-Public' }, @{ Id = 'SMB1' }, @{ Id = 'WU-SVC' }
    ) {
        $before = Get-PcText
        $r = Invoke-SecurityFix -Id $Id
        $r.Success | Should -BeTrue -Because $r.Message
        $r.Verified | Should -BeTrue
        Get-PcText | Should -Not -Be $before
        Invoke-Undo
        Get-PcText | Should -Be $before
    }
    It 'undoes all of them together, whatever the order' {
        $before = Get-PcText
        foreach ($id in @('WU-SVC', 'DEF-ASR', 'FW-Public', 'DEF-PUA', 'SMB1', 'DEF-CLOUD', 'FW-Domain', 'DEF-RTP', 'FW-Private')) { (Invoke-SecurityFix -Id $id).Success | Should -BeTrue }
        Invoke-Undo
        Get-PcText | Should -Be $before
    }
    It 'changes nothing and writes no undo step for <Id> when it is in place already' -ForEach @(
        @{ Id = 'DEF-RTP' }, @{ Id = 'DEF-CLOUD' }, @{ Id = 'DEF-PUA' }, @{ Id = 'DEF-ASR' }, @{ Id = 'FW-Domain' }, @{ Id = 'FW-Private' }, @{ Id = 'FW-Public' }, @{ Id = 'SMB1' }, @{ Id = 'WU-SVC' }
    ) {
        [void](Invoke-SecurityFix -Id $Id)
        $n = $script:Core.Rollback.Count; $changes = $script:Core.Changes.Count; $state = Get-PcText
        $r = Invoke-SecurityFix -Id $Id
        $r.Message | Should -Be 'Already in place.'
        $r.Verified | Should -BeTrue
        $script:Core.Rollback.Count | Should -Be $n
        $script:Core.Changes.Count | Should -Be $changes
        Get-PcText | Should -Be $state
    }
    It 'never writes a step that turns protection off on a PC where it was on' {
        $script:Pc.DisableRealtimeMonitoring = $false; $script:Pc.MAPSReporting = 2; $script:Pc.PUAProtection = 1; $script:Pc.Smb1 = 'Disabled'; $script:Pc.Update = 'Automatic'
        foreach ($k in @('Domain', 'Private', 'Public')) { $script:Pc.Firewall[$k] = 'True' }
        # The blocks themselves, without the check Invoke-SecurityFix makes first.
        foreach ($id in @('DEF-RTP', 'FW-Domain', 'FW-Private', 'FW-Public', 'SMB1', 'WU-SVC')) { & (Get-SecurityFixAction -Id $id) }
        $script:Core.Rollback.Count | Should -Be 0
    }
    It 'waits for Defender to start before it checks real-time protection' {
        $script:Asked = 0
        Mock Start-Sleep { }
        Mock Get-MpComputerStatus { $script:Asked++; [pscustomobject]@{ RealTimeProtectionEnabled = ($script:Asked -gt 4) } }
        (Invoke-SecurityFix -Id 'DEF-RTP').Verified | Should -BeTrue
        Should -Invoke Start-Sleep -Times 3 -Exactly -Scope It
    }
    It 'puts PUA protection back into audit mode, and does not count audit mode as on' {
        $script:Pc.PUAProtection = 2
        Test-SecurityFixApplied -Id 'DEF-PUA' | Should -BeFalse
        [void](Invoke-SecurityFix -Id 'DEF-PUA')
        $script:Pc.PUAProtection | Should -Be 1
        Invoke-Undo
        $script:Pc.PUAProtection | Should -Be 2
    }
    It 'does not count three rules of your own as the standard set' {
        $script:Pc.Asr = @{}
        foreach ($id in @($script:AsrCisRules.Keys | Select-Object -First 5)) { $script:Pc.Asr[$id] = 1 }
        Test-SecurityFixApplied -Id 'DEF-ASR' | Should -BeFalse
        $own = @($script:Pc.Asr.Keys | Sort-Object)
        [void](Invoke-SecurityFix -Id 'DEF-ASR')
        $script:Pc.Asr.Count | Should -Be 13
        Invoke-Undo
        @($script:Pc.Asr.Keys | Sort-Object) | Should -Be $own
    }
    It 'does not call SMBv1 off when Windows will not say' {
        Mock Get-WindowsOptionalFeature { throw 'The requested operation requires elevation.' }
        Test-SecurityFixApplied -Id 'SMB1' | Should -BeFalse
    }

    Describe 'Undo first, then change' {
        BeforeEach {
            # What is on disk at the moment something changes.
            $script:OnDisk = 0; $script:Seen = @()
            Mock Save-RollbackArtifacts { $script:OnDisk = $script:Core.Rollback.Count }
            Mock Get-SmbServerConfiguration { [pscustomobject]@{ RequireSecuritySignature = $script:Pc.SmbServer } }
            Mock Get-SmbClientConfiguration { [pscustomobject]@{ RequireSecuritySignature = $script:Pc.SmbClient } }
            Mock Set-SmbServerConfiguration { $script:Seen += $script:OnDisk; $script:Pc.SmbServer = [bool]$RequireSecuritySignature }
            Mock Set-SmbClientConfiguration { $script:Seen += $script:OnDisk; $script:Pc.SmbClient = [bool]$RequireSecuritySignature }
            Mock Get-RegValue { 0 }
            $script:Pc.SmbServer = $false; $script:Pc.SmbClient = $false
        }
        It 'has the undo step of <Id> on disk before anything changes' -ForEach @(
            @{ Id = 'DEF-RTP'; Command = 'Set-MpPreference' }, @{ Id = 'DEF-CLOUD'; Command = 'Set-MpPreference' }, @{ Id = 'DEF-PUA'; Command = 'Set-MpPreference' }, @{ Id = 'DEF-ASR'; Command = 'Add-MpPreference' },
            @{ Id = 'FW-Public'; Command = 'Set-NetFirewallProfile' }, @{ Id = 'SMB1'; Command = 'Disable-WindowsOptionalFeature' }, @{ Id = 'WU-SVC'; Command = 'Set-Service' }
        ) {
            Mock $Command { $script:Seen += $script:OnDisk }
            [void](Invoke-SecurityFix -Id $Id)
            $script:Seen.Count | Should -BeGreaterThan 0
            $script:Seen[0] | Should -Be 1
        }
        It 'has each step on disk before the change it belongs to' {
            (Invoke-SecurityFix -Id 'SMB-SIGN').Success | Should -BeTrue
            $script:Seen | Should -Be @(1, 2)
        }
        It 'changes nothing when the undo step cannot be written' {
            Mock Save-RollbackArtifacts { throw 'The disk is full.' }
            $r = Invoke-SecurityFix -Id 'SMB-SIGN'
            $r.Success | Should -BeFalse
            $r.Message | Should -Match 'The disk is full'
            Should -Invoke Set-SmbServerConfiguration -ParameterFilter { $RequireSecuritySignature } -Times 0 -Exactly -Scope It
        }
        It 'puts everything back when a fix fails halfway' {
            Mock Set-SmbClientConfiguration { throw 'Access denied.' } -ParameterFilter { $RequireSecuritySignature }
            $r = Invoke-SecurityFix -Id 'SMB-SIGN'
            $r.Success | Should -BeFalse
            $r.Message | Should -Be 'Access denied. Nothing was changed.'
            $script:Pc.SmbServer | Should -BeFalse
            $script:Core.Rollback.Count | Should -Be 0
            $script:Core.Changes.Count | Should -Be 0
        }
        It 'keeps the steps of earlier fixes when a later one fails' {
            [void](Invoke-SecurityFix -Id 'DEF-PUA')
            Mock Set-SmbServerConfiguration { throw 'Access denied.' } -ParameterFilter { $RequireSecuritySignature }
            [void](Invoke-SecurityFix -Id 'SMB-SIGN')
            $script:Core.Rollback.Count | Should -Be 1
            $script:Core.Rollback[0] | Should -Match 'PUAProtection'
            $script:Pc.PUAProtection | Should -Be 1
        }
        It 'keeps a step that could not be undone, and says so' {
            Mock Set-SmbClientConfiguration { throw 'Access denied.' } -ParameterFilter { $RequireSecuritySignature }
            Mock Set-SmbServerConfiguration { throw 'The service has stopped.' } -ParameterFilter { -not $RequireSecuritySignature }
            $r = Invoke-SecurityFix -Id 'SMB-SIGN'
            $r.Message | Should -Match 'could not be put back'
            @($script:Core.Rollback | Where-Object { $_ -match 'Set-SmbServerConfiguration' }).Count | Should -Be 1
            $script:OnDisk | Should -Be 1
        }
        It 'notices an undo step that fails without a word' {
            [void]$script:Core.Rollback.Add("Get-Item -LiteralPath 'TestDrive:\nothing-here' -ErrorAction SilentlyContinue")
            Undo-PartialChange -From 0 -ChangesFrom 0 | Should -Be 1
            $script:Core.Rollback.Count | Should -Be 1
        }
    }

    Describe 'Removed apps' {
        BeforeAll {
            foreach ($n in @('Get-AppxPackage', 'Remove-AppxPackage', 'Get-AppxProvisionedPackage', 'Remove-AppxProvisionedPackage')) {
                if (-not (Get-Command $n -ErrorAction SilentlyContinue)) { Set-Item -Path "function:$n" -Value { [CmdletBinding()] param([string]$Name, [string]$Package, [switch]$Online, [string]$PackageName) } }
            }
            Mock Get-AppxPackage { [pscustomobject]@{ Name = 'Contoso.Game'; PackageFamilyName = 'Contoso.Game_x'; PackageFullName = 'Contoso.Game_1' } }
            Mock Get-AppxProvisionedPackage { }
        }
        It 'leaves a note with a command that brings the app back' {
            Mock Remove-AppxPackage { }
            $r = Remove-DebloatApp -AppxName 'Contoso.Game' -FriendlyName 'Game'
            $r.Success | Should -BeTrue -Because $r.Message
            $script:Core.Rollback.Count | Should -Be 1
            $note = $script:Core.Rollback[0]
            $note | Should -Match ([regex]::Escape('-Register "$($_.InstallLocation)\AppXManifest.xml"'))
            @($note -split "`r`n" | Where-Object { $_ -notmatch '^#' }) | Should -BeNullOrEmpty
        }
        It 'leaves no note when the app could not be removed' {
            Mock Remove-AppxPackage { throw 'The app is in use.' }
            (Remove-DebloatApp -AppxName 'Contoso.Game' -FriendlyName 'Game').Success | Should -BeFalse
            $script:Core.Rollback.Count | Should -Be 0
        }
    }

    Describe 'Registry' {
        It 'writes a value back as the type it was' {
            ConvertTo-PsLiteral 5 | Should -Be '5'
            ConvertTo-PsLiteral "it's" | Should -Be "'it''s'"
            ConvertTo-PsLiteral ([byte[]](1, 2, 255)) | Should -Be '([byte[]]@(1,2,255))'
            ConvertTo-PsLiteral ([string[]]('a', "b'; calc")) | Should -Be "@('a','b''; calc')"
        }
        It 'restores a <Kind> value, its type included' -Skip:(-not $script:OnWindows) -ForEach @(
            @{ Kind = 'DWord'; Value = 7 }, @{ Kind = 'QWord'; Value = 5000000000 }, @{ Kind = 'String'; Value = "it's 1" }, @{ Kind = 'ExpandString'; Value = 'x\y' },
            @{ Kind = 'MultiString'; Value = [string[]]('one', "two's") }, @{ Kind = 'Binary'; Value = [byte[]](0, 1, 254) }
        ) {
            $key = 'HKCU:\Software\W11SO-Test-{0}' -f [guid]::NewGuid().ToString('N')
            try {
                New-Item -Path $key | Out-Null
                New-ItemProperty -Path $key -Name 'v' -Value $Value -PropertyType $Kind | Out-Null
                Set-RegValueTracked -Path $key -Name 'v' -Value 1 -Type DWord
                (Get-Item $key).GetValueKind('v') | Should -Be 'DWord'
                Invoke-Undo
                [string](Get-Item $key).GetValueKind('v') | Should -Be $Kind
                (@((Get-ItemProperty $key).v) -join '|') | Should -Be (@($Value) -join '|')
            } finally { Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction SilentlyContinue }
        }
        It 'removes the keys it created, but not one that something else uses by then' -Skip:(-not $script:OnWindows) {
            $key = 'HKCU:\Software\W11SO-Test-{0}' -f [guid]::NewGuid().ToString('N')
            try {
                New-Item -Path $key | Out-Null
                Set-RegValueTracked -Path "$key\a\b\c" -Name 'v' -Value 1 -Type DWord
                New-ItemProperty -Path "$key\a" -Name 'other' -Value 1 | Out-Null
                Invoke-Undo
                Test-Path -LiteralPath "$key\a\b" | Should -BeFalse
                (Get-ItemProperty -LiteralPath "$key\a").other | Should -Be 1
            } finally { Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction SilentlyContinue }
        }
        It 'removes a value that was not there, and writes no step for one that is right already' -Skip:(-not $script:OnWindows) {
            $key = 'HKCU:\Software\W11SO-Test-{0}' -f [guid]::NewGuid().ToString('N')
            try {
                Set-RegValueTracked -Path $key -Name 'v' -Value 1 -Type DWord
                Set-RegValueTracked -Path $key -Name 'v' -Value 1 -Type DWord
                $script:Core.Rollback.Count | Should -Be 1
                Invoke-Undo
                Test-Path -LiteralPath $key | Should -BeFalse -Because 'the fix had created the key'
            } finally { Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }
}
