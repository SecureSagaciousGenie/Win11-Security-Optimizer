<#
    UntrustedInput.Tests.ps1
    Author: Ahmad Shaukat
    Names and values found on the PC, and archives from the internet, are data.
    They must never turn into code in the rollback script, which is later run as
    administrator, or into files outside the folder they are extracted to.
#>

BeforeDiscovery {
    # Straight quote, both curly quotes (PowerShell treats them as quotes too),
    # a line break, a subexpression, a comment end and a plain semicolon.
    $script:Hostile = @(
        @{ Kind = 'straight quote'; Text = "x'; Start-Process calc; '" }
        @{ Kind = 'curly quotes'; Text = ('x{0}; Start-Process calc; {1}' -f [char]0x2019, [char]0x2018) }
        @{ Kind = 'line break'; Text = "x`r`nStart-Process calc" }
        @{ Kind = 'subexpression'; Text = '$(Start-Process calc)' }
        @{ Kind = 'comment end'; Text = 'x #> Start-Process calc <#' }
        @{ Kind = 'semicolon'; Text = 'x; Start-Process calc' }
    )
}

Describe 'Untrusted input' {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'TestSetup.ps1')
        function Get-RollbackAst {
            $t = $null; $e = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseInput(($script:Core.Rollback.ToArray() -join "`r`n"), [ref]$t, [ref]$e)
            @($e) | Should -BeNullOrEmpty
            return $ast
        }
        function Get-RollbackCommandName {
            return @((Get-RollbackAst).FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Sort-Object -Unique)
        }
        function Get-RollbackString {
            return @((Get-RollbackAst).FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) | ForEach-Object { $_.Value })
        }
    }
    AfterAll { $script:Core.Rollback.Clear(); Restore-TestEnvironment }
    BeforeEach {
        Set-StrictMode -Version 2.0
        $script:Core.Rollback.Clear(); $script:Core.Changes.Clear(); $script:Core.Backups.Clear()
        Mock Assert-SafeToChange { }
        Mock Save-RollbackArtifacts { }
    }

    Context 'Rollback script' {
        It 'a startup entry with a <Kind> in its name and command stays text' -ForEach $script:Hostile {
            Mock Get-RegValue { $Text }.GetNewClosure()
            Mock Test-Path { $true }
            Mock New-Item { }
            Mock New-ItemProperty { }
            Mock Remove-ItemProperty { }
            foreach ($enable in @($false, $true)) {
                $r = Set-StartupItemState -Type RegistryRun -Location 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name $Text -Enable $enable -Command $Text
                $r.Success | Should -BeTrue -Because $r.Message
            }
            $script:Core.Rollback.Count | Should -Be 2
            @(Get-RollbackCommandName | Where-Object { $_ -notin @('Test-Path', 'New-Item', 'New-ItemProperty', 'Remove-ItemProperty', 'Out-Null') }) | Should -BeNullOrEmpty
            Get-RollbackString | Should -Contain $Text
        }
        It 'a startup shortcut with a <Kind> in its name stays text' -ForEach $script:Hostile {
            Mock Test-Path { $false }
            (Set-StartupItemState -Type StartupFolder -Location $TestDrive -Name $Text -Enable $false).Success | Should -BeTrue
            Get-RollbackCommandName | Should -Be @('Rename-Item')
        }
        It 'an earlier registry value with a <Kind> stays text' -ForEach $script:Hostile {
            Mock Test-Path { $true }
            Mock Get-ItemProperty { [pscustomobject]@{ V = $Text } }.GetNewClosure()
            foreach ($type in @('String', 'DWord')) { Backup-RegValue -Path 'HKLM:\SOFTWARE\X' -Name 'V' -Type $type }
            @(Get-RollbackCommandName | Where-Object { $_ -notin @('Test-Path', 'New-Item', 'New-ItemProperty', 'Out-Null') }) | Should -BeNullOrEmpty
            @(Get-RollbackString | Where-Object { $_ -eq $Text }).Count | Should -Be 2
        }
    }

    Context 'Archives' {
        It 'extracts only the expected top-level file, never one that points elsewhere' {
            Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
            $zip = Join-Path $TestDrive 'crafted.zip'
            $fs = [System.IO.File]::Create($zip)
            $z = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
            foreach ($n in @('../tool.exe', '..\tool.exe', 'sub/tool.exe', '/tool.exe', 'other.exe', 'tool.exe')) {
                $s = $z.CreateEntry($n).Open(); $b = [System.Text.Encoding]::ASCII.GetBytes($n); $s.Write($b, 0, $b.Length); $s.Dispose()
            }
            $z.Dispose(); $fs.Dispose()
            $dest = Join-Path $TestDrive 'out/inner'
            New-Item -ItemType Directory -Path $dest -Force | Out-Null
            $got = @(Expand-ZipEntrySafe -ZipPath $zip -Destination $dest -Names @('tool.exe'))
            $got.Count | Should -Be 1
            Get-Content -LiteralPath $got[0] -Raw | Should -Be 'tool.exe'
            @(Get-ChildItem -LiteralPath (Join-Path $TestDrive 'out') -Recurse -File).Count | Should -Be 1
        }
    }
}
