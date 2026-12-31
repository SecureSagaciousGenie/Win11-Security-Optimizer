# Changelog

Author: Ahmad Shaukat

All notable changes to this project. Versions follow [Semantic Versioning](https://semver.org/).

## [1.3.0] - 2026-12-31

### Security
- An elevated run no longer trusts what a normal program can set. Up to 1.2.0 it
  loaded PowerShell modules from the user's Documents folder first and took its
  data folder and log path from environment variables. A program running as the
  same user could plant a module or change a variable and have its code run, or
  files written, as administrator the next time the tool was started. Now
  `CleanStart.ps1` runs before anything else and puts back the paths Windows
  itself reports. Everyone on 1.2.0 or older should update.
- Session logs, Hayabusa and Chainsaw results and temp files of an elevated run
  moved from the user's folders to folders only administrators can change.
- The rollback script loads the modules of Windows only, and its instructions
  use `-NoProfile`.
- `Start.bat` clears the variables that make .NET load a profiler DLL, and works
  from a folder with a quote in its name.

### Added
- **Evidence logging:** the 27 audit settings of the CIS benchmark, command lines
  in process events, PowerShell script logging and larger event logs. Each fix
  only adds and can be undone.
- **Optional CIS level fixes**, offered one by one: the other eight ASR rules,
  SmartScreen that cannot be clicked away and an administrator prompt every time.
- NIST SP 800-171, CIS and MITRE D3FEND numbers under each check in the window,
  in the report and in the JSON, with a summary by requirement.
  `docs/FRAMEWORK-MAPPING.md` lists them and says where a fix is weaker than CIS.
- A check that tells you when normal programs can change this tool's own folder.
- The dashboard shows what to fix first and the results by NIST SP 800-171
  requirement.
- `Scan.ps1 -OutHtml` writes the report without the window.
- A PowerShell Gallery package with `Invoke-W11SecurityScan`,
  `Start-W11SecurityOptimizer` and `Get-W11FrameworkMap`. Not published yet.
- Release files carry a signed record of the build, which `gh attestation verify`
  checks.
- `docs/THREAT-MODEL.md`, `MAINTAINERS.md`, `CONTRIBUTING.md` and issue forms.
- `SECURITY.md` states authorized use and a second way to report privately.

### Changed
- Four new logging checks count towards the score and two checks are stricter, so
  the score of an unchanged PC can drop.
- Workflow actions moved off Node.js 20, are pinned to a commit and are kept
  current by Dependabot.
- The license names the maintainer.
- The README says that the JSON backup covers registry changes. It said every
  change; other changes are undone by the rollback script.

### Fixed
- The undo step is on disk before a setting changes. It used to be written
  afterwards, and not at all when a fix failed halfway. Such a fix is now put
  back at once.
- Undo steps put back what was there. For Defender real-time, cloud and PUA
  protection, the firewall, SMBv1 and the Windows Update service they always
  switched the setting off, whatever it had been before, and a fix applied twice
  added a second step. A fix that is in place now changes nothing and adds none.
- Turning on real-time protection waits until Defender runs. The tool used to
  check too early and call a fix that had worked not verified.
- Undoing a registry fix restores the type of the value too and removes the keys
  the fix had to create.
- The ASR check counts the eight standard rules. Any three rules in Block mode
  used to pass. PUA protection in audit mode no longer passes either.
- Creating the restore point leaves the setting for how often Windows makes one
  as it was.
- The window: status marks and severity labels have their colours again, card
  titles are no longer black on black, rows have no light band over the text, the
  **Fix** buttons are in view and long status lines wrap. A test now measures the
  contrast of every text on every page.
- A check no longer ends in "Could not read" when its registry key exists but
  holds no values.
- The note left for a removed app holds a command that brings it back. The path
  in it was empty.
- **Open Backup Folder** opens the folder the backups are really in.
- `Start.bat` keeps Windows line endings in the zip. With the wrong ones cmd.exe
  can miss a label.

## [1.2.0] - 2026-10-12

### Security
- Every file written into `%ProgramData%\Win11SecurityOptimizer` is owned by
  Administrators straight after the write. Before, an elevated write left the
  file owned by the admin user; the next launch failed the ownership check and
  deleted the whole folder, rollback scripts included.
- Background runspaces start read-only. They never secure, lock, re-own or
  quarantine the data folder.
- An untrusted data folder is moved aside to `*.untrusted-<guid>`, never
  deleted. A dialog names it and warns that its old rollback scripts are not
  trusted. Nothing in it is run.
- The Defender driver path check canonicalises the path first, closing a `..\`
  traversal bypass.
- Administrators are found by SID S-1-5-32-544 and Guest by RID 501, so both
  checks work in every Windows language.
- Every external tool run is preceded by an integrity check: locked tools
  folder, install record, recorded SHA-256 and, for Sysinternals tools, a valid
  MS signature.
- Native programs take separate argument tokens and their exit codes are
  checked. Their stderr no longer aborts a run under Windows PowerShell 5.1.

### Added
- **Autoruns Pro Tool.** Downloads autorunsc from Sysinternals on demand,
  requires an MS signature, never sends anything to VirusTotal and turns the
  results into Investigate cards.
- **Pro Tools dialog** with purpose, license, installed version and a minimum
  level for Hayabusa and Chainsaw.
- **Baseline and drift.** Save a snapshot of autostarts, services, tasks,
  admins, users, Defender exclusions, listeners, hosts entries, ASR rules,
  firewall profiles and WMI subscriptions; later scans show what is new.
- **Credential-theft hardening:** LSA protection, Credential Guard (audit),
  WDigest, PowerShell 2.0, NetBIOS name resolution, mDNS, SMB signing and
  patch age.
- **Sysmon (opt-in).** Enables the built-in Windows Sysmon feature or installs
  standalone Sysmon with a bundled, SHA-256 pinned sysmon-modular config and a
  512 MB log. Fully reversible.
- **HTML report** with every value encoded and no scripts.
- **Evidence pack:** event logs, a system snapshot, processes, TCP connections
  and findings, zipped with a SHA-256 manifest.
- **Card actions:** Scan with Defender, Open location and Copy details. Filter
  chips All, Alert, Review, Info and Clean.
- **Headless scan** `src\Scan.ps1 -OutJson <file> [-Deep]` with exit codes
  0 clean, 1 review, 2 alert and 3 error.
- **Debloat** shows an impact level and a one-line risk note per app, with
  Recommended and Minimal presets. The confirm dialog lists each removal with
  how to get it back.
- Sidebar chips for elevation, Sysmon, baseline and Pro Tools.
- Pester test suite, PSScriptAnalyzer gate and an integration workflow that
  runs the real fixes, downloads and rollbacks on an elevated Windows runner.
- Release workflow: a `v*` tag builds a draft release with a zip of the
  repository and `SHA256SUMS.txt`. The Publish release workflow, run by hand
  with the tag, re-checks the checksums and publishes it.

### Fixed
- In 1.1.0 the window closed with "The property 'Visibility' cannot be found
  on this object" as soon as a background scan finished, so Run Full Scan never
  showed results. Handlers built with `GetNewClosure()` could not see script
  state; the same flaw meant the Pro Tools consent was never accepted.
- Background scans ran their work against the window's own runspace from a
  second thread, because a script block stays bound to the runspace that
  created it. That could corrupt state and close the window a few seconds into
  a scan. The work is now rebuilt inside the background runspace.
- Run Full Scan runs the security, app, investigation and startup scans one
  after another and reports any scan that failed.
- The Alert filter chip closed the app when one card or none matched.
- Pro Tools runs ended in "The variable '$tool' cannot be retrieved" and
  showed no cards. Chainsaw also refused its own verified install, and its
  stderr output aborted the hunt.
- The Refresh button failed on every page.
- Hayabusa and Chainsaw cards said only "look at the sample events" and showed
  none. They now say which Windows event matched and what it means, show the
  real events (computer, threat name, file, account, program), give a next
  step and concrete search terms, and offer Open location and Scan with
  Defender for files that still exist. Every card shows its evidence, and Copy
  details and the HTML report include it.
- An error inside any button or timer now shows a message and is logged; the
  app stays open.
- The CI self-test clicks Run Full Scan, every filter chip, Refresh, Deep Scan,
  the Debloat presets, the card actions, Save report, Baseline save and
  compare, Evidence pack and all three Pro Tools (through the consent window
  and the verified download) on an elevated Windows runner.
- Only one background job runs at a time, and the button that started it is
  disabled until it finishes.
- Investigate cards sort by status, then severity.
- `Build-Exe.ps1` produced a script that did not parse; it now inlines the
  feature files and has `-MergeOnly`.
- Several `.Count` and JSON array cases that broke under Windows PowerShell
  5.1 StrictMode.

## [1.1.0] and earlier

See the git history.
