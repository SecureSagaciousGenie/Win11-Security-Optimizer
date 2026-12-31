# Releasing

Author: Ahmad Shaukat

For the maintainer.

## A new version

1. Set the version in `src/SecurityCore.ps1` and `Build-Exe.ps1`, and the date in
   `CHANGELOG.md`. Merge to `main` once the checks are green.
2. Tag it: `git tag v1.3.0` and `git push origin v1.3.0`. The Release workflow
   runs the tests, builds the zip and `SHA256SUMS.txt`, records where they were
   built and leaves a draft.
3. Read the draft. Then run the **Publish release** workflow with the tag. It
   checks the files against their checksums again and publishes.

## The PowerShell Gallery

Once:

1. Sign in at https://www.powershellgallery.com and create an API key that may
   push only `Win11SecurityOptimizer`. Give it an end date.
2. In the repository settings, add an environment called `powershell-gallery`
   with yourself as required reviewer, and store the key there as
   `PSGALLERY_API_KEY`.

For each version, after the release is public: run the **Publish to the
PowerShell Gallery** workflow with the tag.

## A security fix

1. Open a draft advisory under **Security > Advisories** and describe the flaw,
   the affected versions and the fixed one.
2. Publish the release first, then the advisory. Request a CVE from the draft if
   the flaw reached a published release.
3. Credit whoever found it, in the way they want.
