<#
    Frameworks.Tests.ps1
    Author: Ahmad Shaukat
    The NIST, CIS and D3FEND numbers: complete, well formed, the same in the tool
    and in docs\FRAMEWORK-MAPPING.md, and never worded as proof of compliance.
#>

Describe 'Frameworks' {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'TestSetup.ps1')
        function New-Result {
            param([string]$Id, [string]$Status = 'Pass')
            $f = New-Finding -Id $Id -Category 'c' -Name "check $Id" -Severity 'Medium' -Status $Status -Observed 'o' -Expected 'e' -Detail 'd' -Advice 'a'
            Add-FrameworkReference -Findings @($f)
            return $f
        }
        $script:MapDoc = [System.IO.File]::ReadAllText((Join-Path $script:RepoRoot 'docs/FRAMEWORK-MAPPING.md')) -replace "`r", ''
        function Get-DocRow {
            param([string]$Heading)
            $part = ($script:MapDoc -split '(?m)^## ' | Where-Object { $_.StartsWith($Heading + "`n") })
            return @([regex]::Matches($part, '(?m)^\| `([^`]+)` \| (.+) \|$') | ForEach-Object { '{0} | {1}' -f $_.Groups[1].Value, $_.Groups[2].Value })
        }
    }
    AfterAll { Restore-TestEnvironment }
    BeforeEach { Set-StrictMode -Version 2.0 }

    It 'shows the same fixes, in the same words, in the tool and in the document' {
        Get-DocRow 'Fixes' | Should -Be $script:FrameworkFixRows
        Get-DocRow 'Checks that only report' | Should -Be $script:FrameworkCheckRows
    }
    It 'has a row for every check with a requirement behind it' {
        $files = @(Get-ChildItem -Path (Join-Path $script:RepoRoot 'src') -Recurse -Filter *.ps1 | ForEach-Object { $_.FullName })
        $ids = @(foreach ($f in $files) { [regex]::Matches([System.IO.File]::ReadAllText($f), "New-Finding -Id '([A-Z0-9-]+)'") | ForEach-Object { $_.Groups[1].Value } }) + @('FW-Domain', 'FW-Private', 'FW-Public')
        # Not about the PC's security settings: Defender missing altogether, and this tool's own folder.
        $missing = @($ids | Sort-Object -Unique | Where-Object { $_ -notin @('DEF-000', 'TOOL-FOLDER') -and -not (Get-FrameworkReference -Id $_) })
        $missing | Should -BeNullOrEmpty
    }
    It 'uses well-formed numbers only' {
        foreach ($id in $script:FrameworkMap.Keys) {
            $r = $script:FrameworkMap[$id]
            foreach ($n in $r.Nist800171Rev2) { $n | Should -Match '^3\.\d{1,2}\.\d{1,2}$' -Because $id; $script:RequirementTitle.Contains($n) | Should -BeTrue -Because "$id $n" }
            foreach ($n in $r.Nist800171Rev3) { $n | Should -Match '^03\.\d{2}\.\d{2}$' -Because $id }
            foreach ($n in $r.D3fend) { $n | Should -Match '^D3-[A-Z0-9]+ [A-Z]' -Because $id }
            @($r.Nist800171Rev2).Count | Should -BeGreaterThan 0 -Because $id
        }
    }
    It 'says "No CIS item" and "None" together or not at all' {
        foreach ($row in $script:FrameworkFixRows) { $c = @($row -split ' \| '); $c.Count | Should -Be 6 -Because $row; ($c[3] -eq 'None') | Should -Be ($c[4] -eq 'None') -Because $row }
    }
    It 'puts the numbers on each finding and formats them on one line' {
        $f = New-Result 'LLMNR'
        $f.Frameworks.Nist800171Rev2 | Should -Be @('3.4.2', '3.4.6', '3.4.7')
        Format-FrameworkReference -Reference $f.Frameworks | Should -Be 'NIST 800-171 3.4.6, 3.4.7 | CIS 18.6.4.4'
        Format-FrameworkReference -Reference (Get-FrameworkReference -Id 'HVCI') | Should -Be 'NIST 800-171 3.4.2 | CIS 18.9.5.3'
        Format-FrameworkReference -Reference (Get-FrameworkReference -Id 'PSV2') | Should -Be 'NIST 800-171 3.4.6, 3.4.7'
        Format-FrameworkReference -Reference $null | Should -Be ''
        (New-Result 'TOOL-FOLDER').Frameworks | Should -BeNullOrEmpty
    }
    It 'groups by requirement and never counts an unread check as passed' {
        $s = @(Get-RequirementSummary -Findings @((New-Result 'LLMNR'), (New-Result 'MDNS' 'Fail'), (New-Result 'PSV2' 'Info'), (New-Result 'SMB1' 'Error')))
        $row = @($s | Where-Object { $_.Requirement -eq '3.4.6' })[0]
        $row.Checks | Should -Be 4
        $row.Passed | Should -Be 1
        $row.Open | Should -Be @('check MDNS')
        $row.NotChecked | Should -Be 2
        @($s | Where-Object { $_.Requirement -eq '3.3.1' }) | Should -BeNullOrEmpty
        @(Get-RequirementSummary -Findings @()) | Should -BeNullOrEmpty
    }
    It 'keeps the numbers through JSON, as the headless scan writes them' {
        $j = ConvertTo-Json -InputObject ([ordered]@{ Security = @((New-Result 'WDIGEST')); Requirements = @(Get-RequirementSummary -Findings @((New-Result 'WDIGEST'))) }) -Depth 6 | ConvertFrom-Json
        @($j.Security[0].Frameworks.Cis) | Should -Be @('18.4.7')
        $j.Security[0].Frameworks.CisMatch | Should -Be 'Same value'
        @($j.Requirements | ForEach-Object { $_.Requirement }) | Should -Be @('3.4.2', '3.5.10')
    }
    It 'shows them in the report, with what they do not prove' {
        $html = New-HtmlReport -SecurityFindings @((New-Result 'LLMNR' 'Fail')) -DfirCards @() -MachineName 'PC'
        $html | Should -Match 'By NIST SP 800-171 requirement'
        $html | Should -Match 'does not prove that it is met'
        $html | Should -Match 'NIST 800-171 3\.4\.6, 3\.4\.7 \| CIS 18\.6\.4\.4'
        # A report without references, for example from an older scan file, still works.
        $old = New-Finding -Id 'LLMNR' -Category 'c' -Name 'n' -Severity 'Low' -Status 'Pass'
        New-HtmlReport -SecurityFindings @($old) -DfirCards @() -MachineName 'PC' | Should -Not -Match 'By NIST'
    }

    Context 'Only administrators can change this tool' {
        BeforeAll {
            function Set-AclMock {
                <# SID, rights and Allow or Deny for each entry. #>
                param([object[]]$Entry)
                $script:Aces = @($Entry | ForEach-Object { [pscustomobject]@{ IdentityReference = [pscustomobject]@{ Value = $_[0] }; FileSystemRights = [int]$_[1]; AccessControlType = $_[2] } })
                Mock Get-Acl { $o = New-Object PSObject; $o | Add-Member -MemberType ScriptMethod -Name GetAccessRules -Value { return $script:Aces }; $o }
            }
        }
        It 'passes when others can only read' {
            Set-AclMock @(@('S-1-5-32-544', 0x1F01FF, 'Allow'), @('S-1-5-18', 0x1F01FF, 'Allow'), @('S-1-5-32-545', 0x1200A9, 'Allow'))
            (Get-ToolFolderFinding -Path $TestDrive).Status | Should -Be 'Pass'
        }
        It 'says so when <Who> can write' -ForEach @(
            @{ Who = 'the user'; Sid = 'S-1-5-21-1-2-3-1001'; Rights = 0x1F01FF }
            @{ Who = 'everybody signed in'; Sid = 'S-1-5-11'; Rights = 0x1301BF }
        ) {
            Set-AclMock @(@('S-1-5-32-544', 0x1F01FF, 'Allow'), @($Sid, $Rights, 'Allow'))
            $f = Get-ToolFolderFinding -Path $TestDrive
            $f.Status | Should -Be 'Info'
            $f.Advice | Should -Match 'Program Files'
            (Get-SecurityScore @($f)).Score | Should -Be 100
        }
        It 'ignores a Deny entry' {
            Set-AclMock @(@('S-1-5-32-544', 0x1F01FF, 'Allow'), @('S-1-5-21-1-2-3-1001', 0x1F01FF, 'Deny'))
            (Get-ToolFolderFinding -Path $TestDrive).Status | Should -Be 'Pass'
        }
    }
}
