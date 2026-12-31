# Windows 11 Security Optimizer

[![CI](https://github.com/SecureSagaciousGenie/Win11-Security-Optimizer/actions/workflows/ci.yml/badge.svg)](https://github.com/SecureSagaciousGenie/Win11-Security-Optimizer/actions/workflows/ci.yml)
[![Integration](https://github.com/SecureSagaciousGenie/Win11-Security-Optimizer/actions/workflows/integration.yml/badge.svg)](https://github.com/SecureSagaciousGenie/Win11-Security-Optimizer/actions/workflows/integration.yml)
[![Latest release](https://img.shields.io/github/v/release/SecureSagaciousGenie/Win11-Security-Optimizer)](https://github.com/SecureSagaciousGenie/Win11-Security-Optimizer/releases/latest)
[![License: MIT](https://img.shields.io/github/license/SecureSagaciousGenie/Win11-Security-Optimizer)](LICENSE)

Author: Ahmad Shaukat

A free, open-source tool that hardens a Windows 11 PC, checks it for signs of
compromise and removes bloat, all from one window. No installer. Download,
double-click **`Start.bat`** and it runs on the Windows PowerShell 5.1 that ships
with Windows.

> **Nothing changes until you tick a box and confirm.** Before the first change
> the tool creates a System Restore point and starts a rollback script, so every
> change can be undone.

---

## Screenshots

![Dashboard with the score, what to fix first and the results by NIST SP 800-171 requirement](docs/screenshots/dashboard.png)

| Every check with its NIST and CIS numbers | What was found, what to do and the evidence |
|---|---|
| ![Security page with a Fix button per check](docs/screenshots/security.png) | ![Investigate page with a Chainsaw result](docs/screenshots/investigate.png) |
| **One HTML report, grouped by requirement** | **Apps you can remove, and what stops working** |
| ![HTML report by NIST SP 800-171 requirement](docs/screenshots/report.png) | ![Debloat page](docs/screenshots/debloat.png) |

The tests take these pictures on a build machine, so no real PC is shown. A new
Windows server scores badly here; that is the machine, not the tool.

---

## Features

**Harden**
- Audits Defender, firewall, SmartScreen, UAC, SMBv1, LLMNR, AutoRun, RDP,
  Secure Boot, TPM, BitLocker and more. Each finding has a risk tier and a fix.
- Credential-theft hardening: LSA protection, WDigest, PowerShell 2.0, NetBIOS
  and mDNS name resolution, SMB signing, Credential Guard and patch age.
- Evidence logging: the audit policy, command lines, PowerShell scripts and log
  sizes an investigation needs, most of them off on a new PC.
- Opt-in continuous logging with Sysmon: enables the built-in Windows feature or
  installs MS Sysmon with a bundled, pinned sysmon-modular config.
- Shows the NIST SP 800-171, CIS and D3FEND numbers each check supports.
- Every fix is read back after it runs, is safe to apply twice and can be undone.

**Investigate**
- Plain-English compromise checks: hidden or extra admins, backdoor accounts,
  startup persistence, exposed remote access, risky ports and shares, Defender
  exclusions and hosts-file tampering.
- Deep Scan: masquerading processes, programs running from Temp or AppData,
  suspicious command lines and event-log triage.
- Pro Tools (opt-in, downloaded on demand): Hayabusa and Chainsaw event-log hunts
  with a minimum level, and Sysinternals Autoruns for every autostart location.
- Baseline and drift: save a known-good snapshot and see what is new since.
- Card actions: Scan with Defender, Open location and Copy details. Filter by
  Alert, Review, Info or Clean.

**Report and respond**
- One self-contained HTML report, safe to open anywhere.
- Evidence pack: event logs, processes with hashes and signers, TCP connections,
  a snapshot and the findings, zipped with a SHA-256 manifest.
- Headless scan for scripts and RMM tools, with exit codes, JSON and HTML.
- Results grouped by NIST SP 800-171 requirement, for your own records.

**Clean up**
- Debloat with an impact level, a one-line risk note and a reinstall route per
  app, plus Recommended and Minimal presets.
- Startup manager with publisher and signature status; disabling is reversible.

---

## Quick start

1. Download the latest release zip and `SHA256SUMS.txt` from
   [Releases](https://github.com/SecureSagaciousGenie/Win11-Security-Optimizer/releases)
   and check the hash (see [Verifying a release](#verifying-a-release)).
2. Extract it, keeping `Start.bat` next to the `src` folder. A folder only
   administrators can change is best, for example
   `C:\Program Files\Win11-Security-Optimizer`, because you start the tool as
   administrator.
3. Double-click **`Start.bat`** and accept the admin prompt. Scanning works
   without admin; applying fixes does not.
4. Click **Run Full Scan**.

> **Why a `.bat` and not an `.exe`?** An unsigned `.exe` from the internet is
> flagged by SmartScreen and often quarantined. `Start.bat` runs the same tool
> with the built-in PowerShell, so there is nothing to quarantine and every line
> is readable. Maintainers with a code-signing certificate can build a signed
> `.exe` with `Build-Exe.ps1`.

## Requirements

- Windows 11 (Windows 10 works).
- Windows PowerShell 5.1, built into Windows.
- Administrator rights to apply changes. `Start.bat` asks for them.

The core tool needs no internet connection and sends nothing to the project.
Outbound traffic happens only for features you opt into:
- **Cloud-delivered protection** (`DEF-CLOUD`) turns on Defender's own cloud
  lookups and safe-sample submission to MS.
- **Update signatures** (`DEF-SIG`) asks Defender to fetch new definitions.
- **Pro Tools** download Hayabusa and Chainsaw from GitHub, or Autoruns from
  Sysinternals, after a consent screen.
- **Sysmon** downloads standalone Sysmon from Sysinternals only when Windows
  has no built-in Sysmon feature.

---

## Safety: how every change is protected

1. **Read-only by default.** Scans only read. Nothing changes until you confirm.
2. **Restore point first.** Created before the first change in a session. If
   System Protection is off, the tool turns it on for the system drive and leaves
   it on.
3. **Backup before every registry change.** The previous value is saved to a
   JSON backup.
4. **Rollback script.** Each undo step is in `Rollback_*.ps1` before its setting
   changes, and it puts back what was there, not a default. A fix that fails
   halfway is put back at once. On every change to the scripts a
   real Windows machine gets 30 of the 34 fixes at once, undoes them and compares
   the registry, Defender, the firewall, the audit policy and the logs.
5. **Verify after apply.** Each fix is read back to confirm it took effect.
6. **Idempotent.** A fix that is already in place changes nothing and adds no
   rollback step.
7. **Admin-owned data.** Everything an elevated run executes, writes or reads
   back lives in a folder only Administrators and SYSTEM can write. Ownership is
   checked before every use. A folder that fails the check is moved aside, never
   trusted and never deleted.
8. **Clean start.** Before anything else, the tool puts back the module path,
   search path and system folders that Windows itself reports, so nothing a
   normal program planted there runs as administrator.
9. **Verified downloads.** Hayabusa and Chainsaw must match a pinned or
   GitHub-published SHA-256. Autoruns and Sysmon must carry a valid MS signature.
   Both checks run again before every run. Anything that fails is refused.

### Where your data lives

```
%ProgramData%\Win11SecurityOptimizer\     Administrators and SYSTEM write, Users read
  backups\     Backup_*.json, Rollback_*.ps1
  baselines\   baseline.json, baseline.prev.json
  tools\       downloaded Pro Tools, Autoruns and Sysmon
  sysmon\      verified copy of the bundled Sysmon config
  evidence\    staging for evidence packs (deleted after zipping)
  logs\        session_*.log, Hayabusa and Chainsaw results (only you and
               administrators can read these)

%ProgramData%\Win11SecurityOptimizer-temp-*\   temp files of an elevated run
                                              (deleted when the window closes)

%LOCALAPPDATA%\Win11SecurityOptimizer\    without administrator rights, and Scan.ps1
  logs\        session_*.log
```

Reports and evidence packs are saved where you choose (Documents by default).

### To undo changes

Run the rollback script shown in the **Restore & Logs** tab from an elevated
PowerShell:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "$env:ProgramData\Win11SecurityOptimizer\backups\Rollback_<timestamp>.ps1"
```

Or open it and run only the steps you want to undo. The System Restore point
rolls back the whole machine.

---

## Fixes

Each fix has a risk tier:

- **Safe:** widely recommended, low risk.
- **Elevated:** standard hardening that may affect some setups.
- **High-risk:** can break things. Hidden unless you tick **Include high-risk
  fixes**.
- **Audit-only:** reported, never changed (Secure Boot, TPM, BitLocker, Tamper
  Protection, Credential Guard, patch age and who can change the tool's folder).

**Apply Recommended Fixes** applies Safe and Elevated items, and High-risk only
when ticked. Its confirm dialog groups every change by tier. Fixes marked
"one by one" are optional and never part of a bulk apply.

"Rollback" below means the step the tool writes to `Rollback_*.ps1`. For a
registry value it restores the previous value, or deletes the value when it did
not exist before.

| ID | Tier | What it changes | How to undo |
|---|---|---|---|
| `DEF-RTP` | Safe | Turns Defender real-time protection on. | Rollback turns it off again if it was off. |
| `DEF-CLOUD` | Safe | Defender MAPS reporting to Advanced and sample submission to SendSafeSamples. | Rollback restores both settings. |
| `DEF-PUA` | Safe | Turns on blocking of potentially unwanted apps. | Rollback restores the setting: off or audit. |
| `DEF-SIG` | Safe | Asks Defender to download new definitions. | Nothing to undo; definitions update on their own anyway. |
| `DEF-ASR` | Elevated | Adds eight ASR rules in Block mode, merged into existing rules (Office child processes, obfuscated scripts, LSASS credential theft, vulnerable drivers, WMI persistence and more). | Rollback removes the rules it added and restores the ones it changed. |
| `FW-Domain` | Safe | Turns the Domain firewall profile on. | Rollback turns it off again if it was off. |
| `FW-Private` | Safe | Turns the Private firewall profile on. | Rollback turns it off again if it was off. |
| `FW-Public` | Safe | Turns the Public firewall profile on. | Rollback turns it off again if it was off. |
| `SS-EXPLORER` | Safe | `HKLM\...\CurrentVersion\Explorer` `SmartScreenEnabled` = `Warn`. | Rollback restores the value. |
| `UAC-ENABLE` | Safe | `HKLM\...\Policies\System` `EnableLUA` = 1. Restart needed. | Rollback restores the value. |
| `UAC-CONSENT` | Safe | `ConsentPromptBehaviorAdmin` = 5 (prompt for consent for non-Windows binaries). | Rollback restores the value. |
| `UAC-SECUREDESK` | Safe | `PromptOnSecureDesktop` = 1. | Rollback restores the value. |
| `SMB1` | Elevated | Disables the SMB1Protocol optional feature. Restart may be needed. | Rollback re-enables the feature if it was on. |
| `LLMNR` | Elevated | `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient` `EnableMulticast` = 0. | Rollback restores the value. |
| `AUTORUN` | Safe | `HKLM\...\Policies\Explorer` `NoDriveTypeAutoRun` = 255 (AutoRun off for all drives). | Rollback restores the value. |
| `ACCT-GUEST` | Safe | Disables the built-in Guest account (RID 501). | Rollback re-enables it by SID. |
| `WU-SVC` | Safe | Sets a disabled Windows Update service to Manual. | Rollback sets it back to Disabled. |
| `HVCI` | High-risk | Memory integrity: `HKLM\SYSTEM\...\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity` `Enabled` = 1. Restart needed; old drivers can fail to load. | Rollback restores the value, then restart. |
| `RDP-ENABLED` | High-risk | Turns Remote Desktop off: `fDenyTSConnections` = 1. | Rollback restores the value. |
| `RDP-NLA` | Elevated | Requires Network Level Authentication for RDP: `UserAuthentication` = 1. | Rollback restores the value. |
| `LSA-PPL` | High-risk | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` `RunAsPPL` = 2 (no UEFI lock). Build 22621 or later only. Restart needed; some LSA plug-ins stop loading. | Rollback restores the value, then restart. |
| `WDIGEST` | Safe | `...\SecurityProviders\WDigest` `UseLogonCredential` = 0, so no plain-text passwords in memory. | Rollback restores the value. |
| `PSV2` | Elevated | Disables the Windows PowerShell 2.0 optional feature. | Rollback re-enables the feature. |
| `NBTNS` | Elevated | `NetbiosOptions` = 2 on every `NetBT\Parameters\Interfaces\Tcpip_{GUID}` key. | Rollback restores each interface's value. |
| `MDNS` | Elevated | `HKLM\SYSTEM\...\Dnscache\Parameters` `EnableMDNS` = 0. Casting and printer discovery may stop. | Rollback restores the value. |
| `SMB-SIGN` | Elevated | Requires SMB signing on the server side, the client side or both (only the side that needs it). | Rollback sets that side back to not required. |
| `LOG-AUDIT` | Elevated | Turns on the 27 audit settings of the CIS benchmark: sign-ins, programs started, account and policy changes. Never turns one off. | Rollback restores each setting. |
| `LOG-CMDLINE` | Elevated | `...\Policies\System\Audit` `ProcessCreationIncludeCmdLine_Enabled` = 1. A password typed into a command ends up in the Security log. | Rollback restores the value. |
| `LOG-PSBLOCK` | Elevated | `HKLM\SOFTWARE\Policies\...\PowerShell\ScriptBlockLogging` `EnableScriptBlockLogging` = 1. A password inside a script ends up in the PowerShell log. | Rollback restores the value. |
| `LOG-SIZE` | Safe | Lets the Security log grow to 192 MB, Application, Setup and System to 32 MB and PowerShell to 128 MB. | Rollback restores each size. |
| `ASR-CIS` | Elevated, one by one | The other eight ASR rules of the CIS Defender benchmark: five block, three only log. Merged into existing rules. | Rollback removes or restores each rule. |
| `SS-BLOCK` | Elevated, one by one | SmartScreen blocks unknown downloads with no way to go on: `EnableSmartScreen` = 1, `ShellSmartScreenLevel` = `Block`. | Rollback restores both values. |
| `UAC-ALWAYS` | Elevated, one by one | `ConsentPromptBehaviorAdmin` = 2, so Windows' own programs ask too. | Rollback restores the value. |
| `SYSMON` | High-risk, one by one | Enables the built-in Sysmon feature or installs MS Sysmon, with the bundled config and a 512 MB log. Installs a driver and a service. | Rollback uninstalls Sysmon (after re-checking its hash), restores the log size and turns the feature off if the tool turned it on. |

Other changes: **Debloat** removals are undone from the MS Store (see
[docs/REINSTALL.md](docs/REINSTALL.md)). **Startup** toggles move or rename the
entry and can be switched back on in the same tab.

## Framework mapping

[docs/FRAMEWORK-MAPPING.md](docs/FRAMEWORK-MAPPING.md) lists, for each fix, the
NIST SP 800-171 requirement it supports (Rev 2 and Rev 3), the matching CIS
Benchmark item and the closest MITRE D3FEND technique. It also says where the fix
is weaker than CIS. The same numbers appear under each check in the Security
tab, in the report and in the JSON.

| 34 fixes against the CIS Benchmarks | Fixes |
|---|---|
| Set the same value | 12 |
| Same effect, set on the PC and not through policy | 13 |
| Weaker than CIS | 6 |
| No CIS item | 3 |

The tool does not check or certify compliance with any framework.

---

## Investigate

Written for someone who is not a security expert. Each card says what was found,
why it matters and what to do. Cards sort by status, then severity.

- **Built-in checks:** extra or hidden admins, enabled local accounts (including
  names ending in `$`), startup persistence, RDP, risky listening ports and
  shares, Defender exclusions and hosts-file redirects.
- **Deep Scan:** processes masquerading as Windows files, programs running from
  Temp, AppData or Downloads, unsigned programs on the network, encoded
  PowerShell and download cradles, shadow-copy deletion, cleared logs, new
  services, new admins and logon brute force.
- **Pro Tools:** Hayabusa and Chainsaw hunt the event logs with Sigma rules.
  Autoruns lists every autostart location and flags non-MS entries in image
  hijack, AppInit, Known DLLs, LSA, boot execute, Winlogon and WMI. Each tool is
  downloaded only after a consent screen that names its author, license, source
  and size. See [docs/DFIR-TOOLS.md](docs/DFIR-TOOLS.md).
- **Baseline and drift:** **Save as baseline** stores a snapshot. **Compare with
  baseline** shows new admins, users, services, tasks, autostarts, Defender
  exclusions, WMI subscriptions, ports, hosts entries and ASR or firewall changes.
- **Sysmon:** a card shows whether Sysmon runs and how many days of evidence
  its log holds.

This is triage, not a forensic suite. When in doubt, investigate before you
delete anything.

## Debloat

Only apps that are actually installed are listed. Each row shows:

- **Impact:** Low, Medium or High, for how much you might miss it.
- **If removed:** one line on what stops working.
- **Reinstall route** in the confirm dialog, which lists every app before
  anything is removed.

**Preset: Recommended** ticks the apps most people never use. **Preset: Minimal**
ticks only the Low-impact ones among them. Removal uninstalls the app for your
account and removes the provisioned copy, so new accounts do not get it. Work or
school Teams is not affected.
Every app is reinstallable; see [docs/REINSTALL.md](docs/REINSTALL.md).

## Reports, evidence and headless scans

- **Save report** (Restore & Logs tab) writes one HTML file with the score,
  findings, cards, drift, Pro Tools results, the changes made this session and
  the installed tool versions with their SHA-256. It has no scripts and no
  external resources. It contains user names and file paths, so share it with
  care.
- **Evidence pack** (admin) exports the Security, System, Application, Defender,
  PowerShell, Task Scheduler and Sysmon logs, a snapshot, processes, TCP
  connections and the findings. `manifest.json` records the SHA-256 of every
  file, the machine, the operator and the UTC time.
- **Headless scan:**

  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File .\src\Scan.ps1 -OutJson C:\Reports\scan.json [-OutHtml C:\Reports\scan.html] [-Deep]
  ```

  Read-only. Exit code 0 clean, 1 something to review, 2 an alert, 3 the scan
  failed. Suits Action1, Intune or any RMM that reads exit codes.

---

## Licensing

This project is MIT. It ships no third-party program.

| Component | License | How it ships |
|---|---|---|
| Hayabusa, Chainsaw | GPL-3.0 | downloaded at runtime |
| Autoruns, standalone Sysmon | Sysinternals license | downloaded at runtime, never redistributed |
| Built-in Sysmon | Windows feature | enabled, not downloaded |
| sysmon-modular config | MIT | bundled with notice |
| Sigma rules | DRL 1.1 | via Hayabusa and Chainsaw |

Full attribution and the reasons behind each choice:
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## Verifying a release

Each release has a zip and `SHA256SUMS.txt`, built by the release workflow from
the tagged commit. Check the zip before extracting it:

```powershell
$expected = (Get-Content .\SHA256SUMS.txt).Split(' ')[0]
$actual = (Get-FileHash .\Win11-Security-Optimizer-v1.3.0.zip -Algorithm SHA256).Hash
if ($actual -ne $expected) { throw 'Hash mismatch. Do not use this zip.' }
```

From 1.3.0 GitHub also signs a record of the build. With the
[GitHub CLI](https://cli.github.com) you can check that the zip came from this
repository and from which commit:

```powershell
gh attestation verify .\Win11-Security-Optimizer-v1.3.0.zip --repo SecureSagaciousGenie/Win11-Security-Optimizer
```

## Script signing (maintainers)

Releases are not signed automatically; signing needs your own certificate and is
done by hand. Signed scripts help where an execution policy is set by Group
Policy (`AllSigned` or `RemoteSigned`), because Group Policy overrides the
`-ExecutionPolicy Bypass` that `Start.bat` passes.

1. Get an Authenticode code-signing certificate: a public CA for wide use, or an
   enterprise CA for in-house use. Its root must be trusted on target machines,
   and the publisher must be in Trusted Publishers to run without a prompt.
2. Download the release zip, verify its hash and extract it.
3. Sign every script from an elevated or certificate-owning session:

   ```powershell
   $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Select-Object -First 1
   if (-not $cert) { throw 'No code-signing certificate found.' }
   $files = @(Get-ChildItem -LiteralPath .\src -Recurse -Filter *.ps1) + @(Get-Item -LiteralPath .\Build-Exe.ps1)
   foreach ($f in $files) {
       $r = Set-AuthenticodeSignature -LiteralPath $f.FullName -Certificate $cert -HashAlgorithm SHA256 -TimestampServer 'http://timestamp.digicert.com'
       if ($r.Status -ne 'Valid') { throw ("{0}: {1}" -f $f.Name, $r.StatusMessage) }
   }
   ```

4. Check the result:

   ```powershell
   Get-ChildItem -LiteralPath .\src -Recurse -Filter *.ps1 | Get-AuthenticodeSignature | Where-Object Status -ne 'Valid'
   ```

   No output means every script is signed and valid.
5. Zip the signed folder, write a new SHA-256 for it and attach both to the
   release under a distinct name such as `-signed.zip`.

Notes:
- A signature covers the exact bytes. Any later edit, including a line-ending
  change, breaks it. Sign last.
- Do not edit or re-encode `config/sysmon/sysmonconfig.xml`. It is pinned by
  SHA-256 and the tool refuses a changed copy.
- `Start.bat` cannot carry a signature. Under `AllSigned`, users run
  `src\Optimizer.ps1` from an elevated PowerShell with `-STA`.
- The rollback script is written on each machine, so it is unsigned. Under
  `AllSigned`, sign it with the same certificate before running it, or paste its
  commands into an elevated PowerShell.
- To sign the `.exe` from `Build-Exe.ps1`, use the same command on
  `dist\Windows11SecurityOptimizer.exe`.

---

## Project layout

```
Start.bat                    double-click this
Build-Exe.ps1                optional: build an .exe (maintainers)
Build-Module.ps1             builds the PowerShell Gallery package (maintainers)
src\CleanStart.ps1           runs first: puts back the paths Windows reports
src\Optimizer.ps1            the GUI
src\SecurityCore.ps1         scan, harden, debloat, DFIR, downloads, rollback
src\Scan.ps1                 headless scan
src\features\                Autoruns, baseline, hardening, logging, CIS level,
                             frameworks, Sysmon, report, evidence
config\sysmon\               bundled sysmon-modular config (MIT, pinned)
module\                      the commands of the gallery package
docs\                        framework mapping, threat model, DFIR tools, reinstall
tests\                       Pester tests and fixtures
.github\workflows\           CI, integration on a real Windows runner, release
```

## Development

```powershell
Invoke-Pester -Path .\tests -Output Detailed          # Pester 5.5 or later
.\tests\Invoke-Analyzer.ps1                            # PSScriptAnalyzer, fails on errors
powershell -NoProfile -ExecutionPolicy Bypass -STA -File .\src\Optimizer.ps1 -SelfTest
```

The self-test renders the window, loads the Pro Tools dialogs, runs the
read-only engines, prints `SELFTEST_OK` and exits. CI runs Pester and the
analyzer on Windows PowerShell 5.1. The integration workflow applies real fixes,
downloads and rollbacks on an elevated Windows runner.

## FAQ

**Does scanning change anything?** No. Scans only read.

**Can I use it without admin?** Yes, for scanning and investigating. Fixes,
debloat, startup toggles, baselines and evidence packs need admin.

**Can I undo everything?** Yes: the rollback script, the JSON backups and the
System Restore point.

**Will my antivirus flag it?** `Start.bat` uses the built-in PowerShell, so
there is no unsigned binary. Some products flag DFIR tools such as Hayabusa by
category; that is expected.

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md). What the tool
defends itself against, and what it does not, is in the
[threat model](docs/THREAT-MODEL.md). Use the tool only on computers you own or
are authorized to administer.

## Maintainer

Ahmad Shaukat, Principal Information Security Engineer. He decides what goes in,
answers vulnerability reports and publishes the releases; see
[MAINTAINERS.md](MAINTAINERS.md).
Site: https://ahmadwhosecures.is-a.dev/

## License

[MIT](LICENSE). Provided as-is, without warranty. You are responsible for the
changes you choose to apply. Review the source and test before broad use.
