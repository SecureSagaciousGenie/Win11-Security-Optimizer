# Threat model

Author: Ahmad Shaukat

What this tool defends itself against, how, and what it leaves open. Written for
people who review it before they run it.

## What is at stake

You start the tool as administrator. Whoever can change what it loads, runs or
writes gets administrator rights on that PC.

## Who could try

1. A program running as the same user, without administrator rights. This is the
   main one: it can change that user's folders, registry and environment.
2. Another standard user of the same PC.
3. Someone who changes a download on its way, or a file in a release.
4. Whoever chose the names the tool reads: files, services, startup entries and
   event log text.

## Ways in and what stops them

| Way in | What stops it | Where it is tested |
|---|---|---|
| A fake PowerShell module in the user's Documents folder | `CleanStart.ps1` runs before any command and leaves only the module folders of Windows | `tests/CleanStart.Tests.ps1`; the `clean-start` job plants a module on a real Windows machine; version 1.2.0 loads it there, this one does not |
| Changed variables for the system folders, search path or log path | The same file puts back what Windows itself reports; the log path is no longer read from a variable | the same |
| A swapped rollback script, tool, log or result file | Everything an elevated run writes is in a folder only administrators can change. The owner of every file is checked at each start; a folder that fails is moved aside | `tests/SecurityCore.Tests.ps1`, `tests/CleanStart.Tests.ps1` |
| A swapped file in the temp folder while something compiles | An elevated run has its own temp folder, created with its permissions in one step | the `clean-start` job |
| A changed download of Hayabusa, Chainsaw, Autoruns or Sysmon | SHA-256 pinned or from GitHub, or a valid MS signature; checked again before every run | `tests/Features.Tests.ps1`; the `pro-tools` job flips one byte and expects a refusal |
| An archive entry that points outside its folder | Only the expected top-level file is extracted | `tests/UntrustedInput.Tests.ps1` |
| A startup entry or registry value written to become code in the rollback script | Quoted with the escaper of PowerShell itself; line breaks removed from comments | `tests/UntrustedInput.Tests.ps1` |
| The same trick aimed at the HTML report | Every value is encoded; the report has no script | `tests/Reporting.Tests.ps1` |
| A fix that breaks the PC, or an undo step that leaves it weaker | Risk tiers, a restore point, the old value saved and a rollback script that puts it back | `tests/Undo.Tests.ps1`; the `hardening` job applies 30 fixes at once on a real Windows machine, undoes them and compares the state before and after |
| A release file changed after it was built | `SHA256SUMS.txt`, and from 1.3.0 a signed record of the build | `release.yml` |

## What it does not stop

- **A program that already has administrator rights.** Nothing on that PC can be
  trusted then, this tool included.
- **A tool folder that normal programs can change**, such as Downloads. They
  could edit the scripts before you start them. The scan tells you ("Only
  administrators can change this tool"). Extract it to `C:\Program Files`.
- **What Windows does before the first line runs.** `Start.bat` is run by
  cmd.exe, which first runs the user's `AutoRun` value if there is one. To avoid
  that, open PowerShell as administrator and start `src\Optimizer.ps1` with
  `-NoProfile -STA`.
- **Unsigned scripts.** The project has no code-signing certificate. The README
  shows how to sign them with yours.
- **Flaws in Hayabusa, Chainsaw, Autoruns, Sysmon or Windows.** Report those to
  their makers.
- **A PC that hides an attacker well.** This is triage. It can miss things.

## Found a gap?

Report it privately; see [SECURITY.md](../SECURITY.md).
