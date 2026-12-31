# Framework mapping

Author: Ahmad Shaukat

Which requirement each fix supports, and how close its setting is to the CIS
Benchmarks. Checked on 31 December 2026 against:

- NIST SP 800-171 Rev 2 and Rev 3
- CIS MS Windows 11 Enterprise Benchmark v5.1.1. Item numbers without a prefix
  come from here.
- CIS MS Defender Antivirus Benchmark v1.0.1. CIS moved its Defender items here
  in 2026, so older mappings point at numbers that no longer exist.
- MITRE D3FEND 1.7.0

The CIS numbers were read from Tenable's audit files for these versions.

The same numbers are in the tool: under each check in the Security tab, in the
HTML report and in the JSON of the headless scan. Both come from
`src/features/Frameworks.ps1`, and a test compares it with this page.

The numbers move between versions. Check them against your own copy before you
use them in an audit.

## What this is not

This tool does not check or certify compliance. A NIST requirement also needs
scope, policy, people and evidence; one setting on one PC never meets it alone.
The mapping is my reading, not an official one.

## Fixes

Every fix supports 3.4.2 (Rev 3: 03.04.02), security configuration settings. The
table lists what comes on top of that.

How close to CIS:

- **Same value:** the fix sets what the CIS item asks for, in the same place.
- **Same effect:** the setting ends up the same, but the fix sets it on the PC
  and not through policy. A scanner that only reads policy keys can still
  report it as failed.
- **Weaker:** CIS asks for more.
- **None:** no CIS item for it.

12 fixes set the same value, 13 have the same effect, 6 are weaker and 3 have no CIS item.

Three of the weaker ones have an optional stricter fix that reaches the CIS level:
`ASR-CIS`, `SS-BLOCK` and `UAC-ALWAYS`.

| Fix | 800-171 Rev 2 | 800-171 Rev 3 | CIS item | How close | Closest D3FEND technique |
|---|---|---|---|---|---|
| `DEF-RTP` | 3.14.2, 3.14.5 | 03.14.02 | Defender 1.10.5 | Same effect | D3-FCR File Content Rules |
| `DEF-CLOUD` | 3.14.2 | 03.14.02 | Defender 1.5.3, 1.5.4 | Same effect | D3-FHRA File Hash Reputation Analysis |
| `DEF-PUA` | 3.14.2 | 03.14.02 | Defender 1.16 | Same effect | D3-EDL Executable Denylisting |
| `DEF-SIG` | 3.14.4 | 03.14.02 | None | None | D3-SU Software Update |
| `DEF-ASR` | 3.14.2 | 03.14.02 | Defender 1.6.1 | Weaker: 8 of the 16 rules; `ASR-CIS` adds the rest | D3-ACH Application Configuration Hardening |
| `FW-Domain` | 3.13.1, 3.13.6 | 03.13.01, 03.13.06 | 9.1.1 | Same effect | D3-ITF Inbound Traffic Filtering |
| `FW-Private` | 3.13.1, 3.13.6 | 03.13.01, 03.13.06 | 9.2.1 | Same effect | D3-ITF Inbound Traffic Filtering |
| `FW-Public` | 3.13.1, 3.13.6 | 03.13.01, 03.13.06 | 9.3.1 | Same effect | D3-ITF Inbound Traffic Filtering |
| `SS-EXPLORER` | 3.14.2 | 03.14.02 | 18.10.77.2.1 | Weaker: warns, but the user can still go on; `SS-BLOCK` stops that | D3-FHRA File Hash Reputation Analysis |
| `UAC-ENABLE` | 3.1.5, 3.1.7 | 03.01.05, 03.01.07 | 2.3.17.6 | Same value | D3-UAP User Account Permissions |
| `UAC-CONSENT` | 3.1.7 | 03.01.07 | 2.3.17.2 | Weaker: sets 5, CIS asks for 1 or 2; `UAC-ALWAYS` sets 2 | D3-UAP User Account Permissions |
| `UAC-SECUREDESK` | 3.1.7 | 03.01.07 | 2.3.17.7 | Same value | D3-UAP User Account Permissions |
| `SMB1` | 3.4.6, 3.4.7 | 03.04.06 | 18.4.2, 18.4.3 | Same effect: removes the feature | D3-PH Platform Hardening |
| `LLMNR` | 3.4.6, 3.4.7 | 03.04.06 | 18.6.4.4 | Same value | D3-PH Platform Hardening |
| `AUTORUN` | 3.4.6, 3.14.2 | 03.04.06, 03.14.02 | 18.10.8.3 | Same value | D3-PH Platform Hardening |
| `ACCT-GUEST` | 3.1.1, 3.5.1 | 03.01.01, 03.05.01 | 2.3.1.1 | Same value | D3-AL Account Locking |
| `WU-SVC` | 3.14.1 | 03.14.01 | 18.10.94.2.1 | Weaker: turns the service back on, sets no update policy | D3-SU Software Update |
| `HVCI` | 3.4.2 only | 03.04.02 only | 18.9.5.3 | Weaker: no UEFI lock, because a lock cannot be undone | D3-DLIC Driver Load Integrity Checking |
| `RDP-ENABLED` | 3.1.12, 3.4.7 | 03.01.12, 03.04.06 | 18.10.57.3.2.1 (Level 2) | Same effect | D3-PH Platform Hardening |
| `RDP-NLA` | 3.1.12, 3.5.2 | 03.01.12, 03.05.01 | 18.10.57.3.9.4 | Same effect | D3-AA Agent Authentication |
| `LSA-PPL` | 3.4.2 only | 03.04.02 only | 18.9.27.2 | Weaker: no UEFI lock, because a lock cannot be undone | D3-KBPI Kernel-based Process Isolation |
| `WDIGEST` | 3.5.10 | 03.05.07 | 18.4.7 | Same value | D3-CH Credential Hardening |
| `PSV2` | 3.4.6, 3.4.7 | 03.04.06 | None | None | D3-PH Platform Hardening |
| `NBTNS` | 3.4.6, 3.4.7 | 03.04.06 | 18.6.4.2 | Same effect: off on every adapter present, CIS asks for public networks | D3-PH Platform Hardening |
| `MDNS` | 3.4.6, 3.4.7 | 03.04.06 | 18.6.4.1 | Same effect | D3-PH Platform Hardening |
| `SMB-SIGN` | 3.13.15 | 03.13.15 | 2.3.8.1, 2.3.9.2 | Same value | D3-MAN Message Authentication |
| `LOG-AUDIT` | 3.3.1, 3.3.2 | 03.03.01, 03.03.03 | 2.3.2.1, 17.1.1 to 17.9.5 | Same value | D3-OSM Operating System Monitoring |
| `LOG-CMDLINE` | 3.3.1 | 03.03.02 | 18.9.3.1 | Same value | D3-PSA Process Spawn Analysis |
| `LOG-PSBLOCK` | 3.3.1 | 03.03.01 | 18.10.88.1 (Level 2) | Same value | D3-SEA Script Execution Analysis |
| `LOG-SIZE` | 3.3.1 | 03.03.03 | 18.10.26.1.2, 18.10.26.2.2, 18.10.26.3.2, 18.10.26.4.2 | Same effect | D3-OSM Operating System Monitoring |
| `ASR-CIS` | 3.14.2 | 03.14.02 | Defender 1.6.1 | Same effect: with `DEF-ASR`, all 16 rules | D3-ACH Application Configuration Hardening |
| `SS-BLOCK` | 3.14.2 | 03.14.02 | 18.10.77.2.1 | Same value | D3-FHRA File Hash Reputation Analysis |
| `UAC-ALWAYS` | 3.1.7 | 03.01.07 | 2.3.17.2 | Same value | D3-UAP User Account Permissions |
| `SYSMON` | 3.3.1, 3.14.6 | 03.03.01, 03.14.06 | None | None | D3-OSM Operating System Monitoring |

## Checks that only report

| Check | 800-171 Rev 2 | 800-171 Rev 3 | CIS item | Closest D3FEND technique |
|---|---|---|---|---|
| `BITLOCKER` | 3.13.16 | 03.13.08 | BL profile, 18.10.10 | D3-DENCR Disk Encryption |
| `SECUREBOOT` | 3.4.2 only | 03.04.02 only | None | D3-BA Bootloader Authentication |
| `TPM` | 3.4.2 only | 03.04.02 only | None | D3-TBI TPM Boot Integrity |
| `DEF-TAMPER` | 3.14.2 | 03.14.02 | None | D3-PH Platform Hardening |
| `CRED-GUARD` | 3.4.2 only | 03.04.02 only | 18.9.5.5 | D3-HBPI Hardware-based Process Isolation |
| `PATCH-AGE` | 3.14.1 | 03.14.01 | None | D3-SU Software Update |

BitLocker for CUI also has to use FIPS-validated encryption (3.13.11). The tool
does not check that.

## Features

| Feature | 800-171 Rev 2 | 800-171 Rev 3 | Closest D3FEND technique |
|---|---|---|---|
| Baseline and drift | 3.4.1, 3.4.3 | 03.04.01, 03.04.03 | D3-CI Configuration Inventory |
| Compromise checks and Deep Scan | 3.14.6, 3.14.7 | 03.14.06 | D3-PSA Process Spawn Analysis, D3-LAM Local Account Monitoring |
| Hayabusa and Chainsaw hunts | 3.3.5, 3.6.1 | 03.03.05, 03.06.01 | D3-OSM Operating System Monitoring |
| Autoruns | 3.14.6 | 03.14.06 | D3-SICA System Init Config Analysis |
| Evidence pack | 3.3.8, 3.6.1 | 03.03.08, 03.06.01 | None |
| Debloat | 3.4.6 | 03.04.06 | None |
| Rollback script and restore point | None | None | D3-RC Restore Configuration |
