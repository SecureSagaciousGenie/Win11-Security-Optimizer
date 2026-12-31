# Contributing

Author: Ahmad Shaukat

Bug reports, false positives and pull requests are welcome. Vulnerabilities go
through [SECURITY.md](SECURITY.md), never through a public issue.

## Rules for every change

- **Scans only read.** A test checks that `Scan.ps1` calls nothing that changes
  the PC.
- **Every fix can be undone.** It saves what was there, writes its undo step, is
  safe to apply twice and is read back afterwards.
- **Defensive only.** No exploit code, and nothing that reaches another computer.
- **Nothing found on the PC is trusted.** Names and values are quoted before they
  go into a script and encoded before they go into the report.
- **Plain words.** Say what was found, why it matters and what to do, for someone
  who is not a security expert.

## Adding a fix

1. Write the check, the fix and the test for it in a file under `src/features`
   and register them with `Register-SecurityCheck`.
2. Add its row to `src/features/Frameworks.ps1`, `docs/FRAMEWORK-MAPPING.md` and
   the table in the README. Say so if it is weaker than CIS. Tests fail until all
   three agree.
3. Test pass, open and unreadable; apply, apply again and roll back.
4. Add it to the `hardening` job in `.github/workflows/integration.yml`, so it is
   applied and undone on a real machine.

## Running the tests

```powershell
Invoke-Pester -Path .\tests -Output Detailed          # Pester 5.5 or later
.\tests\Invoke-Analyzer.ps1                            # PSScriptAnalyzer
```

Use Windows PowerShell 5.1. That is what users run.
