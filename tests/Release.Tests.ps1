<#
    Release.Tests.ps1
    Author: Ahmad Shaukat
    Release checks: version, the README fix table and licensing table, the
    project documents and the release workflow.
#>

Describe 'Release' {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'TestSetup.ps1')
        $script:Root = Get-RepoRoot
        function Read-RepoText {
            param([Parameter(Mandatory)][string]$Relative)
            $p = Join-Path $script:Root $Relative
            if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { throw ("Missing file: {0}" -f $Relative) }
            return [System.IO.File]::ReadAllText($p)
        }
        function Get-BuiltInFixId {
            <# The quoted Ids of the switch in Get-SecurityFixAction, read from the AST. #>
            $ast = (Get-ScriptAst -Path (Join-Path $script:Root 'src\SecurityCore.ps1')).Ast
            $fn = $ast.Find({ param($n) ($n -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and $n.Name -eq 'Get-SecurityFixAction' }, $true)
            $sw = $fn.Body.Find({ param($n) $n -is [System.Management.Automation.Language.SwitchStatementAst] }, $true)
            return @($sw.Clauses | ForEach-Object { [string]$_.Item1.Value })
        }
        $script:Readme = Read-RepoText 'README.md'
    }
    AfterAll { Restore-TestEnvironment }
    BeforeEach { Set-StrictMode -Version 2.0 }

    It 'is version 1.3.0' {
        $script:Core.Version | Should -Be '1.3.0'
    }
    It 'documents every fix in the README fix table' {
        $ids = @(Get-BuiltInFixId) + @($script:ExtraFixActions.Keys)
        $ids.Count | Should -BeGreaterThan 20
        $missing = @($ids | Where-Object { $script:Readme -notmatch ('\|\s*`{0}`\s*\|' -f [regex]::Escape($_)) })
        $missing | Should -BeNullOrEmpty
    }
    It 'maps every fix in the framework mapping, once, and counts them right' {
        $map = Read-RepoText 'docs\FRAMEWORK-MAPPING.md'
        $fixes = ($map -split '(?m)^## ' | Where-Object { $_ -match '^Fixes' })
        $rows = @([regex]::Matches($fixes, '(?m)^\| `(?<id>[^`]+)` \|.*\| (?<how>Same value|Same effect|Weaker|None)(?::[^|]*)? \| [^|]+ \|\r?$'))
        $ids = @(Get-BuiltInFixId) + @($script:ExtraFixActions.Keys)
        @($rows | ForEach-Object { $_.Groups['id'].Value } | Sort-Object) | Should -Be @($ids | Sort-Object)
        $n = @{}
        foreach ($r in $rows) { $n[$r.Groups['how'].Value]++ }
        $line = '{0} fixes set the same value, {1} have the same effect, {2} are weaker and {3} have no CIS item.' -f $n['Same value'], $n['Same effect'], $n['Weaker'], $n['None']
        $map.Contains($line) | Should -BeTrue -Because $line
        foreach ($pair in @(@('Set the same value', 'Same value'), @('Same effect, set on the PC and not through policy', 'Same effect'), @('Weaker than CIS', 'Weaker'), @('No CIS item', 'None'))) {
            $row = '| {0} | {1} |' -f $pair[0], $n[$pair[1]]
            $script:Readme.Contains($row) | Should -BeTrue -Because $row
        }
    }
    It 'claims no certification and says who may use the tool' {
        (Read-RepoText 'SECURITY.md') | Should -Match '(?m)^## Authorized use'
        $script:Readme | Should -Match 'does not check or certify compliance'
        (Read-RepoText 'docs\FRAMEWORK-MAPPING.md') | Should -Match 'does not check or certify compliance'
    }
    It 'links the maintainer site and never the bare is-a.dev service in <file>' -ForEach @(
        @{ file = 'README.md' }, @{ file = 'SECURITY.md' }
    ) {
        $t = Read-RepoText $file
        $t | Should -Match 'https://ahmadwhosecures\.is-a\.dev/'
        $t | Should -Not -Match 'https://is-a\.dev'
    }
    It 'pins every workflow action to a commit in <file>' -ForEach @(
        @{ file = 'ci.yml' }, @{ file = 'integration.yml' }, @{ file = 'release.yml' }, @{ file = 'publish-release.yml' }, @{ file = 'publish-gallery.yml' }
    ) {
        $y = Read-RepoText (Join-Path '.github\workflows' $file)
        $uses = @([regex]::Matches($y, '(?m)uses:\s*(?<ref>\S+)') | ForEach-Object { $_.Groups['ref'].Value } | Where-Object { $_ -notlike './*' })
        @($uses | Where-Object { $_ -notmatch '@[0-9a-f]{40}$' }) | Should -BeNullOrEmpty
    }
    It 'has the licensing table rows' {
        $rows = @(
            '| Hayabusa, Chainsaw | GPL-3.0 | downloaded at runtime |',
            '| Autoruns, standalone Sysmon | Sysinternals license | downloaded at runtime, never redistributed |',
            '| Built-in Sysmon | Windows feature | enabled, not downloaded |',
            '| sysmon-modular config | MIT | bundled with notice |',
            '| Sigma rules | DRL 1.1 | via Hayabusa and Chainsaw |'
        )
        foreach ($r in $rows) { $script:Readme.Contains($r) | Should -BeTrue -Because $r }
    }
    It 'has the CI badge, a screenshots section and script-signing steps' {
        $script:Readme | Should -Match ([regex]::Escape('actions/workflows/ci.yml/badge.svg'))
        $script:Readme | Should -Match '(?m)^## Screenshots'
        $script:Readme | Should -Match '(?m)^## .*[Ss]igning'
        $script:Readme | Should -Match 'Set-AuthenticodeSignature'
    }
    It 'has a changelog entry for this version and a security policy' {
        (Read-RepoText 'CHANGELOG.md') | Should -Match ('(?m)^## \[{0}\]' -f [regex]::Escape($script:Core.Version))
        (Read-RepoText 'SECURITY.md') | Should -Match '(?m)^## Reporting a vulnerability'
    }
    It 'names Sigma and its DRL 1.1 license in the third-party notices' {
        (Read-RepoText 'THIRD-PARTY-NOTICES.md') | Should -Match 'Detection Rule License \(DRL\) 1\.1'
    }
    It 'keeps em-dashes out of <file>' -ForEach @(
        @{ file = 'README.md' }, @{ file = 'CHANGELOG.md' }, @{ file = 'SECURITY.md' },
        @{ file = 'THIRD-PARTY-NOTICES.md' }, @{ file = 'docs\REINSTALL.md' },
        @{ file = 'docs\FRAMEWORK-MAPPING.md' }, @{ file = 'docs\THREAT-MODEL.md' }, @{ file = 'docs\RELEASING.md' },
        @{ file = 'MAINTAINERS.md' }, @{ file = 'CONTRIBUTING.md' }
    ) {
        (Read-RepoText $file).Contains([string][char]0x2014) | Should -BeFalse
    }
    It 'puts the author line in <file>' -ForEach @(
        @{ file = 'CHANGELOG.md' }, @{ file = 'SECURITY.md' }, @{ file = 'docs\FRAMEWORK-MAPPING.md' }, @{ file = 'docs\THREAT-MODEL.md' }, @{ file = 'docs\RELEASING.md' }, @{ file = 'MAINTAINERS.md' }, @{ file = 'CONTRIBUTING.md' }, @{ file = 'Build-Module.ps1' }, @{ file = 'module\Win11SecurityOptimizer.psm1' }, @{ file = '.github\dependabot.yml' }, @{ file = '.github\workflows\publish-gallery.yml' }, @{ file = '.github\workflows\release.yml' }, @{ file = '.github\workflows\publish-release.yml' }, @{ file = 'tests\Release.Tests.ps1' }
    ) {
        (Read-RepoText $file) | Should -Match 'Author: Ahmad Shaukat'
    }
    It 'publishes only a vN.N.N draft, and only after its checksums verify' {
        $y = Read-RepoText '.github\workflows\publish-release.yml'
        $y | Should -Match '(?m)^on:\s*\r?\n\s+workflow_dispatch:'
        $y | Should -Not -Match '(?m)^\s+(push|pull_request|schedule):'
        $y | Should -Match ([regex]::Escape('TAG: ${{ inputs.tag }}'))
        $y | Should -Not -Match ([regex]::Escape('run: ${{'))
        $y | Should -Match ([regex]::Escape('^v[0-9]+\.[0-9]+\.[0-9]+$'))
        $y | Should -Match 'isDraft'
        $check = $y.IndexOf('sha256sum -c SHA256SUMS.txt')
        $publish = $y.IndexOf('--draft=false')
        $check | Should -BeGreaterThan 0
        $publish | Should -BeGreaterThan $check
    }
    It 'shows pictures that are really in the repository' {
        $pics = @([regex]::Matches($script:Readme, '!\[([^\]]*)\]\((docs/[^)]+)\)'))
        $pics.Count | Should -BeGreaterThan 3
        foreach ($p in $pics) {
            $p.Groups[1].Value | Should -Not -BeNullOrEmpty -Because 'a picture needs a description for people who cannot see it'
            Test-Path -LiteralPath (Join-Path $script:Root $p.Groups[2].Value) | Should -BeTrue -Because $p.Groups[2].Value
        }
    }
    It 'names every file and test the threat model relies on' {
        $text = Read-RepoText 'docs\THREAT-MODEL.md'
        $paths = @([regex]::Matches($text, '`(tests/[A-Za-z]+\.Tests\.ps1)`') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        $paths.Count | Should -BeGreaterThan 4
        foreach ($p in $paths) { Test-Path -LiteralPath (Join-Path $script:Root $p) | Should -BeTrue -Because $p }
        $jobs = Read-RepoText '.github\workflows\integration.yml'
        foreach ($j in @([regex]::Matches($text, 'the `([a-z-]+)` job') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)) { $jobs | Should -Match ('(?m)^  {0}:' -f $j) }
    }
    It 'publishes to the gallery by hand only, from a published release, with the key kept in its environment' {
        $y = Read-RepoText '.github\workflows\publish-gallery.yml'
        $y | Should -Match '(?m)^on:\s*\r?\n\s+workflow_dispatch:'
        $y | Should -Not -Match '(?m)^\s+(push|pull_request|schedule):'
        $y | Should -Match '(?m)^    environment: powershell-gallery'
        $y | Should -Match 'isDraft'
        @([regex]::Matches($y, 'secrets\.')).Count | Should -Be 1
    }
    It 'builds a gallery package that names the maintainer and holds everything the scripts need' {
        $out = Join-Path $TestDrive 'pkg'
        & (Join-Path $script:Root 'Build-Module.ps1') -OutDir $out | Out-Null
        $dir = Join-Path $out 'Win11SecurityOptimizer'
        $m = Test-ModuleManifest -Path (Join-Path $dir 'Win11SecurityOptimizer.psd1')
        [string]$m.Version | Should -Be $script:Core.Version
        $m.Author | Should -Be 'Ahmad Shaukat'
        @($m.ExportedFunctions.Keys | Sort-Object) | Should -Be @('Get-W11FrameworkMap', 'Invoke-W11SecurityScan', 'Start-W11SecurityOptimizer')
        foreach ($f in @('LICENSE', 'THIRD-PARTY-NOTICES.md', 'config/sysmon/sysmonconfig.xml', 'src/CleanStart.ps1', 'src/Optimizer.ps1', 'src/Scan.ps1', 'src/SecurityCore.ps1')) { Test-Path -LiteralPath (Join-Path $dir $f) | Should -BeTrue -Because $f }
        (Get-FileHash -LiteralPath (Join-Path $dir 'config/sysmon/sysmonconfig.xml')).Hash | Should -Be $script:SysmonConfigSha256
        @(Get-ChildItem -LiteralPath $dir -Recurse -File | Where-Object { $_.Extension -in '.exe', '.dll', '.msi' }) | Should -BeNullOrEmpty
    }
    It 'releases on v* tags with the zip and SHA256SUMS.txt, gated on the tests' {
        $y = Read-RepoText '.github\workflows\release.yml'
        $y | Should -Match "(?m)^\s+tags:\s*\r?\n\s+- 'v\*'"
        $y | Should -Match 'SHA256SUMS\.txt'
        $y | Should -Match 'git archive --format=zip'
        $y | Should -Match 'sha256sum -c SHA256SUMS\.txt'
        $y | Should -Match 'uses: \./\.github/workflows/ci\.yml'
        $y | Should -Match 'contents: write'
        (Read-RepoText '.github\workflows\ci.yml') | Should -Match '(?m)^\s+workflow_call:'
    }
}
