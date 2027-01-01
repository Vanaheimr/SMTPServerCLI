# AGENTS.md

For coding agents working in this repository. What the server does and how it is
run is in [README.md](README.md), [SMTPServerCLI/README.md](SMTPServerCLI/README.md)
and [docs/systemd.md](docs/systemd.md); this is what they do not say.

## What is where

| Path | What it is |
|------|------------|
| `SMTPServerCLI/` | The server program: switches, configuration file, accounts, wiring, prompt. |
| `SMTPServerCLITests/` | Its tests (NUnit). |
| `libs/Hermod` | Submodule. **All of SMTP is here**, in `Hermod/SMTP/`: sessions, queue, DKIM, SPF, DMARC, ACME. |
| `libs/Styx`, `libs/MetrologicalCBOR.NET`, `libs/TOTP.NET` | Submodules Hermod is built on. |
| `.github/scripts/systemd-unit.sh` | Starts the published server under a real systemd, in a container. |

A fault in the protocol is fixed in Hermod, not worked around here.

## Build and test

.NET 11 SDK. After a clone: `git submodule update --init --recursive`.

```sh
dotnet build SMTPServerCLI.slnx -c Release
dotnet test SMTPServerCLITests/SMTPServerCLITests.csproj -c Release
dotnet test SMTPServerCLITests/SMTPServerCLITests.csproj -c Release --no-build --filter "FullyQualifiedName~AddressesTests"
```

- The first build compiles the libraries as well and takes minutes.
- The server is developed under Windows and deployed on Debian 13; CI runs both.
  `PrivateFilesTests` (file modes) do not run under Windows, so test anything
  about files, signals or systemd under Linux too.
- After a change to `Systemd/` or to what the server does at its start, run the
  systemd check. It needs Linux and Docker, and starts a privileged container:

  ```sh
  dotnet publish SMTPServerCLI -c Release -r linux-x64 --self-contained true -o /tmp/smtpservercli
  bash .github/scripts/systemd-unit.sh /tmp/smtpservercli
  ```

- To try the server by hand, give it `--config` and `--mailstore` in a temporary
  folder. Without them it writes keys and mail into the project folder.

## Rules that are easy to break

- **This repository is public.** Never commit private keys, passwords,
  `users.txt`, `smtpserver.json` or mail. `SMTPServerCLI/config/` and
  `SMTPServerCLI/mailstore/` are git-ignored for that reason; do not use
  `git add -f` there.
- **Never an open relay.** `RequireAuthForRelay` and `RequireAuthOnSubmission`
  are constants on purpose, and not settings.
- **What the server writes is its own account's alone.** Create files and folders
  with `PrivateFiles`. CI fails on any that others can read.
- **No environment variables as settings.** A default is in `Configuration.cs`,
  `smtpserver.json` goes over it, and a switch over both.
- **A mistake in the settings ends the start with exit code 2** and says what
  would be right. Nothing is ignored silently.
- **Secrets stay out of the journal**: under systemd the first password goes to
  `first-start.txt`, readable by the server's account alone.

## Adding something

- **A setting:** a constant in `Configuration.cs`, a property in
  `ServerSettings.cs`, a line in the table `Entries` of `ConfigurationFile.cs`.
  With a switch, also `Program.cs` and `Usage.cs`. Help and `--write-config`
  stay within 80 columns; a test checks the latter.
- **A command at the prompt:** one file in `CLI/CLICommands/`. It is found by
  itself and registered nowhere.
- **A test with a running server:** `TestServer.Start()` gives it free ports and
  a folder of its own. Do not use fixed ports: another test run may be going on
  beside yours. Any other port comes from `TestServer.FreePort()`, which no other
  run is given. Recipients have to exist: `await server.Type("user add bob")`.
- **Documentation belongs to the change**: the README of `SMTPServerCLI`, and
  `docs/systemd.md` or the root README where they speak of it.

## Style

Follow the file you are in; it differs from the usual C# style:

- The licence header, then `#region Usings`. A `#region` around each member,
  named after it: `#region AccountsOf(Address)`.
- `String`, `Boolean`, `Int32`, not `string`, `bool`, `int`.
- Parameters in PascalCase, local variables in camelCase. Methods that implement
  an interface of Hermod keep its names.
- Types, names and `=` are aligned in columns. A blank line follows the opening
  brace of a longer method.
- XML documentation is prose: what it is for, and why it is so, with the RFC
  and section where there is one. Comments say why, not what.
- Do not reformat what you do not change. Leave line endings to git, but scripts
  in `.github/scripts` have to be LF.

## Submodules and commits

- A change to a library is a pull request in its own repository. Only when it is merged does the submodule here advance, to a commit
  on that library's `master`. Never pin a commit that is only on a branch.
- When Hermod gets a new dependency next to it, that becomes a submodule under
  `libs/` too, and goes into `SMTPServerCLI.slnx` and `nightly.yml`. The project
  references of Hermod expect it at `libs/<repository>`.
- The nightly run builds against the newest `master` of the libraries. If it is
  red while CI is green, a library has changed; the pinned state still works.
- Commit messages are English: a first line that says what is true now ("An
  account sends as its own addresses alone"), then why. No `feat:` or `fix:`.
- Push only when you were asked to.
