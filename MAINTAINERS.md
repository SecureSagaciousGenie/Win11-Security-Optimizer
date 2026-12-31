# Maintainers

Author: Ahmad Shaukat

| Name | GitHub | Role |
|---|---|---|
| Ahmad Shaukat | [SecureSagaciousGenie](https://github.com/SecureSagaciousGenie) | Security maintainer: decides what goes in, answers vulnerability reports, publishes releases |

Site: https://ahmadwhosecures.is-a.dev/

## How a change gets in

1. It goes on a branch. The Pester tests and the analyzer run on Windows
   PowerShell 5.1.
2. A change to a script also runs the integration tests, which apply fixes on a
   real Windows machine, undo them and compare the settings.
3. The maintainer merges it into `main`.

## How a release gets out

GitHub builds it from a tag, after the tests pass, and leaves it as a draft. The
maintainer publishes it. The steps are in [docs/RELEASING.md](docs/RELEASING.md).

## Security reports

Privately, through the **Security** tab. See [SECURITY.md](SECURITY.md) for what
to include and how fast you get an answer.
