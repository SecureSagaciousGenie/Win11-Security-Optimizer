<#
    CleanStart.ps1
    Author: Ahmad Shaukat
    Runs before everything else in Optimizer.ps1 and Scan.ps1.

    An elevated program inherits the environment variables of the user who
    started it, and PowerShell looks for modules in that user's Documents folder
    before it looks in its own. Any program running as that user can change both.
    This file puts back the values Windows itself reports, so nothing planted
    there is loaded, or trusted as a safe place to write, with administrator
    rights.

    Rule for this file: the language and .NET only, no commands. Running a
    command can load a module, which is what this file has to prevent.
    tests\CleanStart.Tests.ps1 checks the rule.
#>

function Get-CleanEnvironment {
    <# The variables to put back, by name. Reads nothing a normal user can
       change: the system folder comes from the Windows API and the data folder
       from the machine registry. Empty when this is not Windows. #>
    param(
        [string]$SystemFolder = [System.Environment]::SystemDirectory,
        [string]$PowerShellFolder = $PSHOME,
        [string]$DataFolder
    )
    if ($SystemFolder -notmatch '^[A-Za-z]:\\') { return @{} }
    $windows = $SystemFolder.Substring(0, $SystemFolder.LastIndexOf('\'))
    $drive = $SystemFolder.Substring(0, 2)
    if (-not $DataFolder) {
        # Read as written. The normal way fills in %SystemDrive% from the
        # environment, which is the very thing that cannot be trusted here.
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList')
        if ($key) {
            $DataFolder = [string]$key.GetValue('ProgramData', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $key.Close()
        }
    }
    $DataFolder = $DataFolder -replace '(?i)%SystemDrive%', $drive
    if ($DataFolder -notmatch '^[A-Za-z]:\\[^%]+$') { $DataFolder = $drive + '\ProgramData' }

    # Windows' own modules. The second entry matters when PowerShell 7 runs this.
    $modules = @($PowerShellFolder + '\Modules')
    $builtIn = $SystemFolder + '\WindowsPowerShell\v1.0\Modules'
    if ($modules -notcontains $builtIn) { $modules += $builtIn }

    return @{
        SystemRoot      = $windows
        windir          = $windows
        SystemDrive     = $drive
        ComSpec         = $SystemFolder + '\cmd.exe'
        ProgramData     = $DataFolder
        ALLUSERSPROFILE = $DataFolder
        PSModulePath    = $modules -join ';'
        PATH            = @($SystemFolder, $windows, ($SystemFolder + '\Wbem'), ($SystemFolder + '\WindowsPowerShell\v1.0')) -join ';'
    }
}

function Use-CleanEnvironment {
    <# Applies Get-CleanEnvironment to this process. Every runspace and child
       process started later inherits it. #>
    $clean = Get-CleanEnvironment
    foreach ($name in $clean.Keys) { [System.Environment]::SetEnvironmentVariable($name, $clean[$name], 'Process') }
}
