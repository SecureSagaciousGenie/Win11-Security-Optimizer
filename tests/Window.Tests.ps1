<#
    Window.Tests.ps1 - the parts of the window that work without one: colours,
    what to fix first, the requirement rows and the column widths. The "GUI
    self-test" job draws the real window and checks the contrast of every text.
    Author: Ahmad Shaukat
#>
BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Opt = Join-Path (Get-RepoRoot) 'src/Optimizer.ps1'
    $ast = (Get-ScriptAst -Path $script:Opt).Ast
    foreach ($n in @('ConvertTo-SecRow', 'ConvertTo-DfirCard', 'Get-FirstFix', 'ConvertTo-ReqRow', 'Resize-StretchColumn', 'Get-ColorContrast')) {
        $fn = $ast.Find({ param($x) ($x -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and $x.Name -eq $n }, $true)
        . ([scriptblock]::Create($fn.Extent.Text))
    }
    $sev = $ast.Find({ param($x) ($x -is [System.Management.Automation.Language.AssignmentStatementAst]) -and "$($x.Left)" -eq '$script:SevBrush' }, $true)
    . ([scriptblock]::Create($sev.Extent.Text))
    $script:State = @{ IsAdmin = $true }
    $script:Main = @(Get-XamlStringFromScript -Path $script:Opt | Where-Object { $_.Name -eq 'script:Xaml' })[0].Xaml
    function ConvertFrom-Hex { param([string]$Hex) return [double[]]@(foreach ($i in 1, 3, 5) { [Convert]::ToInt32($Hex.Substring($i, 2), 16) }) }
    function New-Result { param($Name, $Severity, $Status) [pscustomobject]@{ Id = $Name; Name = $Name; Severity = $Severity; Status = $Status; Fixable = $true; Observed = 'x'; Advice = 'Do this.' } }
}

Describe 'Window' {
    BeforeEach { Set-StrictMode -Version 2.0 }

    Describe 'Colours' {
        It 'measures contrast the way WCAG does' {
            Get-ColorContrast -Front @(0, 0, 0) -Back @(255, 255, 255) | Should -Be 21
            [Math]::Round((Get-ColorContrast -Front (ConvertFrom-Hex '#767676') -Back @(255, 255, 255)), 2) | Should -Be 4.54
        }
        It 'hands the colour of a <S> result over as text that can be read on the panel' -ForEach @(@{ S = 'Pass' }, @{ S = 'Fail' }, @{ S = 'Warning' }, @{ S = 'Info' }, @{ S = 'Error' }) {
            $r = ConvertTo-SecRow (New-Result 'A' 'High' $S)
            $r.StatusBrush | Should -BeOfType [string]
            $r.StatusBrush | Should -Match '^#[0-9A-F]{6}$'
            Get-ColorContrast -Front (ConvertFrom-Hex $r.StatusBrush) -Back (ConvertFrom-Hex '#161B22') | Should -BeGreaterThan 4.5
        }
        It 'gives advice only when there is something to do' {
            (ConvertTo-SecRow (New-Result 'A' 'High' 'Pass')).AdviceText | Should -Be 'Nothing to do.'
            (ConvertTo-SecRow (New-Result 'A' 'High' 'Fail')).AdviceText | Should -Be 'Do this.'
        }
        It 'keeps the text readable on every button and box that sets both colours, in every window' {
            $seen = 0
            foreach ($w in @(Get-XamlStringFromScript -Path $script:Opt)) {
                foreach ($e in @(([xml]$w.Xaml).SelectNodes('//*[@Background and @Foreground]'))) {
                    $front = $e.GetAttribute('Foreground') -replace '^White$', '#FFFFFF'
                    $back = $e.GetAttribute('Background')
                    if ($front -notmatch '^#[0-9A-Fa-f]{6}$' -or $back -notmatch '^#[0-9A-Fa-f]{6}$') { continue }
                    $seen++
                    Get-ColorContrast -Front (ConvertFrom-Hex $front) -Back (ConvertFrom-Hex $back) | Should -BeGreaterThan 4.5 -Because ('{0} in {1}' -f $e.OuterXml.Substring(0, [Math]::Min(120, $e.OuterXml.Length)), $w.Name)
                }
            }
            $seen | Should -BeGreaterThan 6
        }
        It 'keeps the white text on a <S> label readable' -ForEach @(@{ S = 'Critical' }, @{ S = 'High' }, @{ S = 'Medium' }, @{ S = 'Low' }, @{ S = 'Info' }) {
            $card = ConvertTo-DfirCard ([pscustomobject]@{ Title = '[high] Log Cleared'; Severity = $S; Status = 'Alert'; Why = ''; WhatToDo = '' })
            $card.AccentBrush | Should -BeOfType [string]
            Get-ColorContrast -Front @(255, 255, 255) -Back (ConvertFrom-Hex $card.AccentBrush) | Should -BeGreaterThan 4.5
        }
        It 'shows the level of a hunt result once, on its label, and keeps the full title for the report' {
            $card = ConvertTo-DfirCard ([pscustomobject]@{ Title = '[high] Log Cleared'; Severity = 'High'; Status = 'Alert'; Why = ''; WhatToDo = '' })
            $card.ShowTitle | Should -Be 'Log Cleared'
            $card.Title | Should -Be '[high] Log Cleared'
        }
        It 'never binds a colour to a brush made in PowerShell, and gives the window a light text colour' {
            (Get-Content -LiteralPath $script:Opt -Raw) | Should -Not -Match "NotePropertyName \w*Brush -NotePropertyValue \(Get-Brush"
            ([xml]$script:Main).DocumentElement.GetAttribute('Foreground') | Should -Be '#E6EDF3'
        }
    }

    Describe 'What to fix first' {
        It 'lists only open results, worst first, failures before warnings' {
            $rows = @((New-Result 'low' 'Low' 'Fail'), (New-Result 'ok' 'Critical' 'Pass'), (New-Result 'warn' 'High' 'Warning'), (New-Result 'fail' 'High' 'Fail'), (New-Result 'crit' 'Critical' 'Warning'), (New-Result 'opt' 'Low' 'Info'))
            @(Get-FirstFix -Findings $rows | ForEach-Object { $_.Name }) | Should -Be @('crit', 'fail', 'warn', 'low')
        }
        It 'returns nothing for an empty scan' { @(Get-FirstFix -Findings @()).Count | Should -Be 0 }
    }

    Describe 'Requirement rows' {
        It 'shows <P> of <C> in <Color> with <O> open and <N> not judged' -ForEach @(
            @{ P = 2; C = 2; O = 0; N = 0; Color = '#3FB950' }, @{ P = 1; C = 2; O = 1; N = 0; Color = '#D29922' },
            @{ P = 0; C = 1; O = 1; N = 0; Color = '#F85149' }, @{ P = 0; C = 1; O = 0; N = 1; Color = '#8B949E' }
        ) {
            $open = @(for ($i = 0; $i -lt $O; $i++) { "check $i" })
            $row = ConvertTo-ReqRow ([pscustomobject]@{ Requirement = '3.1.5'; Title = 'Least privilege'; Passed = $P; Checks = $C; Open = $open; NotChecked = $N })
            $row.CountText | Should -Be "$P of $C"
            $row.CountBrush | Should -Be $Color
            if ($O) { $row.OpenText | Should -Be 'Open: check 0' }
        }
    }

    Describe 'Column widths' {
        It 'gives the text column what is left and never less than its minimum' {
            $columns = @(36, 248, 78, 170, 250, 74 | ForEach-Object { [pscustomobject]@{ Width = [double]$_ } })
            $list = [pscustomobject]@{ ActualWidth = 862.0; View = [pscustomobject]@{ Columns = $columns } }
            Resize-StretchColumn -List $list -Index 4 -Min 120
            $columns[4].Width | Should -Be 228
            (@($columns | ForEach-Object { $_.Width }) | Measure-Object -Sum).Sum | Should -BeLessThan 862
            $list.ActualWidth = 600.0
            Resize-StretchColumn -List $list -Index 4 -Min 120
            $columns[4].Width | Should -Be 120
        }
        It 'keeps the Fix button in view when the window opens at its own size' {
            $doc = [xml]$script:Main
            $list = @($doc.GetElementsByTagName('ListView') | Where-Object { $_.GetAttribute('x:Name') -eq 'SecList' })[0]
            $fixed = 0; foreach ($c in @($list.GetElementsByTagName('GridViewColumn'))) { if ($c.GetAttribute('Header') -ne 'Advice') { $fixed += [int]$c.GetAttribute('Width') } }
            # Window 1150, minus its frame, the menu and the page margins.
            ($fixed + 120 + 28) | Should -BeLessThan (1150 - 16 - 220 - 52)
        }
    }
}
