<#
    CleanStart.Tests.ps1
    Author: Ahmad Shaukat
    An elevated run must not take modules, folders or its log path from anything
    a program without administrator rights can change. The real-machine half of
    this, with a module actually planted, is in .github\workflows\integration.yml.
#>

BeforeDiscovery {
    $script:OnWindows = ($PSVersionTable.PSEdition -eq 'Desktop') -or ((Test-Path variable:IsWindows) -and $IsWindows)
}

Describe 'Clean start' {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'TestSetup.ps1')
        . (Join-Path $script:RepoRoot 'src/CleanStart.ps1')
        function Get-CommandCall {
            <# The commands a script runs, in order, as written. #>
            param([Parameter(Mandatory)][string]$Relative)
            $parsed = Get-ScriptAst -Path (Join-Path $script:RepoRoot $Relative)
            return @($parsed.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | Sort-Object { $_.Extent.StartOffset } | ForEach-Object { $_.Extent.Text })
        }
    }
    AfterAll { Restore-TestEnvironment }
    BeforeEach { Set-StrictMode -Version 2.0 }

    Context 'CleanStart.ps1' {
        It 'runs no command but its own function, because a command can load a module' {
            @(Get-CommandCall 'src/CleanStart.ps1') | Should -Be @('Get-CleanEnvironment')
        }
        It 'puts every folder back on the drive Windows runs from' {
            $e = Get-CleanEnvironment -SystemFolder 'D:\Windows\system32' -PowerShellFolder 'D:\Windows\System32\WindowsPowerShell\v1.0' -DataFolder '%SystemDrive%\ProgramData'
            $e.SystemRoot | Should -Be 'D:\Windows'
            $e.windir | Should -Be 'D:\Windows'
            $e.SystemDrive | Should -Be 'D:'
            $e.ComSpec | Should -Be 'D:\Windows\system32\cmd.exe'
            $e.ProgramData | Should -Be 'D:\ProgramData'
            $e.ALLUSERSPROFILE | Should -Be 'D:\ProgramData'
        }
        It 'keeps a data folder the machine registry moved elsewhere' {
            (Get-CleanEnvironment -SystemFolder 'C:\Windows\system32' -DataFolder 'E:\Data\ProgramData').ProgramData | Should -Be 'E:\Data\ProgramData'
        }
        It 'never expands another variable in the data folder: <Value>' -ForEach @(
            @{ Value = '%USERPROFILE%\x' }, @{ Value = 'C:\%TEMP%\x' }, @{ Value = '\\server\share' }, @{ Value = 'ProgramData' }
        ) {
            (Get-CleanEnvironment -SystemFolder 'C:\Windows\system32' -DataFolder $Value).ProgramData | Should -Be 'C:\ProgramData'
        }
        It 'searches only the module and program folders of Windows' {
            $e = Get-CleanEnvironment -SystemFolder 'C:\Windows\system32' -PowerShellFolder 'C:\Windows\System32\WindowsPowerShell\v1.0' -DataFolder 'C:\ProgramData'
            $e.PSModulePath | Should -Be 'C:\Windows\System32\WindowsPowerShell\v1.0\Modules'
            @($e.PATH -split ';' | Where-Object { $_ -notlike 'C:\Windows*' }) | Should -BeNullOrEmpty
            $e7 = Get-CleanEnvironment -SystemFolder 'C:\Windows\system32' -PowerShellFolder 'C:\Program Files\PowerShell\7' -DataFolder 'C:\ProgramData'
            $e7.PSModulePath | Should -Be 'C:\Program Files\PowerShell\7\Modules;C:\Windows\system32\WindowsPowerShell\v1.0\Modules'
        }
        It 'changes nothing when this is not Windows' {
            (Get-CleanEnvironment -SystemFolder '').Count | Should -Be 0
        }
        It 'overrides planted values in this process' -Skip:(-not $script:OnWindows) {
            $names = @('SystemRoot', 'windir', 'SystemDrive', 'ComSpec', 'ProgramData', 'ALLUSERSPROFILE', 'PSModulePath', 'PATH')
            $before = @{}; foreach ($n in $names) { $before[$n] = [Environment]::GetEnvironmentVariable($n) }
            try {
                foreach ($n in $names) { [Environment]::SetEnvironmentVariable($n, 'C:\Users\Public\planted') }
                Use-CleanEnvironment
                foreach ($n in $names) { [Environment]::GetEnvironmentVariable($n) | Should -Not -Match 'planted' -Because $n }
                $env:SystemRoot | Should -Be (Split-Path ([Environment]::SystemDirectory) -Parent)
            } finally { foreach ($n in $names) { [Environment]::SetEnvironmentVariable($n, $before[$n]) } }
        }
    }

    Context 'Entry points' {
        It '<_> cleans up before it runs anything that could load a module' -ForEach @('src/Optimizer.ps1', 'src/Scan.ps1') {
            $calls = @(Get-CommandCall $_ | Where-Object { $_ -notlike 'Set-StrictMode*' })
            $calls[0] | Should -Be ". (`$PSScriptRoot + '\CleanStart.ps1')"
            $calls[1] | Should -Be 'Use-CleanEnvironment'
        }
        It 'cleans up again after opening a background runspace, which can put the user folder back' {
            $fn = (Get-ScriptAst -Path (Join-Path $script:RepoRoot 'src/Optimizer.ps1')).Ast.Find({ param($n) ($n -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and $n.Name -eq 'Invoke-Background' }, $true)
            $text = $fn.Extent.Text
            $text.IndexOf('Use-CleanEnvironment') | Should -BeGreaterThan $text.IndexOf('$rs.Open()')
            $text.IndexOf('BeginInvoke()') | Should -BeGreaterThan $text.IndexOf('Use-CleanEnvironment')
        }
        It 'prepares the protected temp folder before anything is compiled' {
            $calls = @(Get-CommandCall 'src/Optimizer.ps1')
            $init = 0; while ($calls[$init] -ne 'Initialize-Core') { $init++ }
            $compile = 0; while ($calls[$compile] -notlike 'Add-Type*') { $compile++ }
            $init | Should -BeLessThan $compile
        }
        It 'starts Windows programs by full path' {
            $calls = @(Get-CommandCall 'src/Optimizer.ps1' | Where-Object { $_ -like 'Start-Process*' })
            $calls.Count | Should -BeGreaterThan 0
            @($calls | Where-Object { $_ -notmatch '-FilePath \(Join-Path \$env:SystemRoot' }) | Should -BeNullOrEmpty
        }
        It 'Start.bat clears the profiler variables and never looks in the current folder' {
            $bat = [System.IO.File]::ReadAllText((Join-Path $script:RepoRoot 'Start.bat'))
            foreach ($v in @('COR_ENABLE_PROFILING', 'COR_PROFILER', 'COR_PROFILER_PATH')) { $bat | Should -Match ('(?m)^set "{0}="\r?$' -f $v) }
            $bat | Should -Match 'NoDefaultCurrentDirectoryInExePath=1'
            $bat | Should -Not -Match "FilePath '%~f0'"
        }
        It 'is part of the merged build, in front of the core' {
            $out = Join-Path $TestDrive 'dist'
            & (Join-Path $script:RepoRoot 'Build-Exe.ps1') -OutDir $out -MergeOnly | Out-Null
            $merged = Join-Path $out '_merged_build.ps1'
            $parsed = Get-ScriptAst -Path $merged
            @($parsed.Errors) | Should -BeNullOrEmpty
            # Statements that run, not the bodies of functions they define.
            $run = @($parsed.Ast.EndBlock.Statements | Where-Object { $_ -isnot [System.Management.Automation.Language.FunctionDefinitionAst] } | ForEach-Object { $_.Extent.Text })
            $run[0] | Should -Be 'Use-CleanEnvironment'
            (Get-Content -LiteralPath $merged -Raw) | Should -Not -Match "\. \(\`$PSScriptRoot \+ '\\CleanStart"
        }
    }

    Context 'Session log and folders' {
        BeforeEach {
            [System.AppDomain]::CurrentDomain.SetData('W11SO.SessionLog', $null)
            Mock Test-IsAdmin { $false }
        }
        AfterAll {
            [System.AppDomain]::CurrentDomain.SetData('W11SO.SessionLog', $null)
            Mock Test-IsAdmin { $false }
            Initialize-Core | Out-Null
        }
        It 'takes no log path from the environment' {
            $planted = Join-Path $TestDrive 'planted.log'
            $env:W11SO_SESSION_LOG = $planted
            try { Initialize-Core | Out-Null } finally { Remove-Item -Path Env:\W11SO_SESSION_LOG }
            $script:Core.LogFile | Should -Not -Be $planted
            Test-Path -LiteralPath $planted | Should -BeFalse
        }
        It 'shares one session log with the background runspaces' {
            Initialize-Core | Out-Null
            $log = $script:Core.LogFile
            Initialize-Core -ReadOnly | Out-Null
            $script:Core.LogFile | Should -Be $log
        }
        It 'elevated: keeps backups, logs and temp files out of the user folders' {
            Mock Test-IsAdmin { $true }
            Mock Initialize-SecureBase {
                $b = Join-Path $env:ProgramData 'Win11SecurityOptimizer'
                New-Item -ItemType Directory -Path (Join-Path $b 'backups'), (Join-Path $b 'logs') -Force | Out-Null
                return $b
            }
            Mock Test-FolderOwnedBySystemOrAdmins { $true }
            Mock Set-TreeOwnerToAdministrators { }
            Mock Set-ItemOwnerAdministrators { }
            Mock Initialize-SecureTemp { }
            Initialize-Core -DataPath (Join-Path $TestDrive 'never-made') | Out-Null
            $base = Join-Path $env:ProgramData 'Win11SecurityOptimizer'
            Split-Path $script:Core.LogFile -Parent | Should -Be (Join-Path $base 'logs')
            $script:Core.LogDir | Should -Be (Join-Path $base 'logs')
            $script:Core.BackupDir | Should -Be (Join-Path $base 'backups')
            Test-Path -LiteralPath (Join-Path $TestDrive 'never-made') | Should -BeFalse
            Should -Invoke Initialize-SecureTemp -Times 1 -Exactly
            # The log file has to belong to Administrators, or the next start
            # would treat the whole folder as planted.
            Should -Invoke Set-ItemOwnerAdministrators -ParameterFilter { $Path -like '*session_*.log' }
        }
        It 'elevated Scan.ps1 leaves the protected folder alone and logs to the user folder' {
            Mock Test-IsAdmin { $true }
            Mock Test-FolderOwnedBySystemOrAdmins { $true }
            Mock Set-ItemOwnerAdministrators { }
            Mock Initialize-SecureTemp { }
            New-Item -ItemType Directory -Path (Join-Path $env:ProgramData 'Win11SecurityOptimizer/logs'), (Join-Path $env:ProgramData 'Win11SecurityOptimizer/backups') -Force | Out-Null
            $before = @(Get-ChildItem -LiteralPath $env:ProgramData -Recurse | ForEach-Object { $_.FullName })
            Initialize-Core -ReadOnly | Out-Null
            $script:Core.LogFile.StartsWith($env:LOCALAPPDATA) | Should -BeTrue
            @(Get-ChildItem -LiteralPath $env:ProgramData -Recurse | ForEach-Object { $_.FullName }) | Should -Be $before
            Should -Invoke Set-ItemOwnerAdministrators -Times 0 -Exactly
            Should -Invoke Initialize-SecureTemp -Times 0 -Exactly
        }
        It 'elevated: never writes through a link planted in the user folder' -Skip:$script:OnWindows {
            Mock Test-IsAdmin { $true }
            Mock Test-FolderOwnedBySystemOrAdmins { $false }
            $data = Join-Path $TestDrive 'linked'; $target = Join-Path $TestDrive 'target'
            New-Item -ItemType Directory -Path $data, $target -Force | Out-Null
            New-Item -ItemType SymbolicLink -Path (Join-Path $data 'logs') -Target $target | Out-Null
            Test-PlainFolder (Join-Path $data 'logs') | Should -BeFalse
            Initialize-Core -DataPath $data -ReadOnly | Out-Null
            Test-PlainFolder (Join-Path $data 'logs') | Should -BeTrue
            @(Get-ChildItem -LiteralPath $target) | Should -BeNullOrEmpty
            Test-Path -LiteralPath $script:Core.LogFile | Should -BeTrue
        }
        It 'the rollback script loads only the modules of Windows' {
            Initialize-Core | Out-Null
            $script:Core.Rollback.Clear()
            try {
                Add-RollbackCommand "Write-Output 'x'" 'test'
                Save-RollbackArtifacts
                $text = Get-Content -LiteralPath $script:Core.RollbackFile -Raw
                $text | Should -Match 'powershell -NoProfile -ExecutionPolicy Bypass -File'
                $first = @((Get-ScriptAst -Path $script:Core.RollbackFile).Ast.EndBlock.Statements)[0].Extent.Text
                $first | Should -Be ('$env:PSModulePath = [Environment]::SystemDirectory + ' + "'\WindowsPowerShell\v1.0\Modules'")
            } finally { $script:Core.Rollback.Clear() }
        }
    }
}
