# SMTPServerCLI

A **ready-to-run, self-contained SMTP server** built on the
[Vanaheimr Hermod](https://github.com/Vanaheimr/Hermod) mail stack, with a
command line to run it from. This project is the thin runnable *instance*: the
wiring, the defaults, the configuration file, the keys and the prompt. It is meant to be
deployed on a real server straight from this git repository. The protocol engine
lives in Hermod and is documented there and in this repository:

- **[`libs/Hermod/Hermod/SMTP/README.md`](../libs/Hermod/Hermod/SMTP/README.md)**:
  the per-RFC support reference. It says what is implemented and how it was
  validated.
- **[`README.md`](../README.md)** at the root of this repository: the
  operational guide. It covers the architecture, the configuration, the
  **DNS setup guide**, deployment, API examples and the known limitations.

This README covers only what is specific to the CLI.

## Design: runs as it is, and one file says what is different

- **It runs without any configuration.** The defaults are constants in
  [`Configuration.cs`](Configuration.cs). There are **no** environment variables
  to set.
- **One file for a server's own settings.** `smtpserver.json` in the
  configuration folder replaces defaults. See
  [The configuration file](#the-configuration-file).
- **Switches change one start.** The settings that are commonly changed for a
  single run have a switch: identity, ports, certificate, DKIM, smarthost,
  folders and the console log. A switch goes over the file and is written
  nowhere. `-h` lists them.
- **Keys are generated, and stay private.** On the first start the server writes
  a self-signed TLS certificate, a DKIM key pair and an SSH host key into
  [`config/`](config/). Git ignores them, and under Linux only the server's own
  account can read them. Back them up: see [`config/README.md`](config/README.md).

## Getting it

```sh
git clone --recurse-submodules git@github.com:Vanaheimr/SMTPServerCLI.git
```

In an existing clone without the libraries:

```sh
git submodule update --init --recursive
```

You need the .NET 11 SDK.

## Building and running

From the repository root:

```sh
dotnet run --project SMTPServerCLI
```

Or build once with `./updateAndBuild.sh` and then start with `./run.sh`. Both
scripts accept the same switches.

On the first start the server generates `config/server.pfx` and
`config/dkim_default.*`. It also creates one account, `admin`, with a random
password. Then it prints the banner and starts listening. The banner shows where
the server answers, the commit each assembly was built from, its folders,
certificate, DKIM selector and outbound route. A box below the banner lists what
needs attention before the server is exposed to the Internet, including the
`admin` password. That password is shown **this once**. Under systemd, where
the banner goes into the journal, it is written to `first-start.txt` in the
state directory instead (see [docs/systemd.md](../docs/systemd.md)).

The default ports are the non-privileged **2525 / 2587 / 2465**, so the server
runs anywhere without root.

A typical start for a real domain:

```sh
dotnet run --project SMTPServerCLI -- --hostname mail.example.org --local-domain example.org
```

### Switches

| Switch | What it does |
|--------|--------------|
| `--hostname <name>` | The public hostname, used in the banner, EHLO and `Received` headers, and the domain reports are sent from. Default: `localhost`. |
| `--local-domain <domain>` | A domain whose mail is stored here. Mail for any other domain is relayed, for authenticated accounts only. Can be given several times and replaces the configured list. `localhost` is always local. |
| `--port`, `--submission-port`, `--implicit-tls-port <number>` | The MTA, submission and SMTPS ports. Defaults: 2525 / 2587 / 2465. On the Internet these are 25 / 587 / 465. |
| `--listen <address>` | An address the three ports are bound on. `0.0.0.0` is every IPv4 address, `::` every IPv6 address, `any` both, `127.0.0.1` this host only. Can be given several times and replaces the configured ones (default: `0.0.0.0`). An MX whose name has an AAAA record should listen on IPv6 too: `--listen any`. |
| `--certificate <file.pfx>`, `--certificate-password <pw>` | Use a real certificate (PKCS#12) instead of the generated self-signed one. |
| `--acme`, `--acme-agree-tos` | Fetch the certificate from Let's Encrypt, and renew it while the server runs. The second says that you agree to its [terms of service](https://letsencrypt.org/repository/); nothing is issued without. See [A certificate from Let's Encrypt](#a-certificate-from-lets-encrypt). |
| `--acme-directory <authority>` | `letsencrypt` (the default), `letsencrypt-staging` to try with, or the URL of another authority's ACME directory. |
| `--acme-contact <address>`, `--acme-port <number>` | An address for the authority to write to, and the port its question is answered on. Default: none, and 80. |
| `--require-starttls` | Refuse `MAIL FROM` on the MTA port until STARTTLS has been negotiated. |
| `--dkim-domain <domain>`, `--dkim-selector <selector>` | The DKIM `d=` and `s=` values. Without `--dkim-domain` the server signs as the first local domain other than `localhost`, the domain its mail is from, and as the hostname where there is none. A selector without a key yet gets a newly generated key pair. |
| `--smarthost <host[:port]>`, `--smarthost-user <name>`, `--smarthost-password <pw>` | Relay all outgoing mail through this server instead of each recipient domain's MX. Use this where outbound port 25 is blocked. |
| `--ssh-port <number>` | The port the command line is served on over SSH. Default: 22525. |
| `--ssh-any` | Serve SSH on every address instead of the loopback only. |
| `--no-ssh` | Do not serve the command line over SSH. |
| `--authorize-ssh-key <account>=<file.pub>` | Let an account in over SSH with the public key in the file: an OpenSSH `.pub`, or what PuTTYgen saves. Can be given several times. |
| `--config-file <file>` | The configuration file. Default: `smtpserver.json` in the configuration folder, where there is one. |
| `--write-config` | Write a configuration file to stdout instead of starting: every setting explained, with what the file and the other switches say in it. |
| `--config <dir>`, `--mailstore <dir>` | Override where the keys and the runtime data live. |
| `--verbose`, `--quiet`, `--log-level <level>` | How much of the log the console shows: `debug`, `info` (the default), `warning`, `error` or `off`. |
| `--version` | Print the commit each assembly was built from, then exit. |
| `--systemd-unit`, `--systemd-socket` | Write the systemd service unit, or the socket unit that binds the SMTP ports for it, to stdout instead of starting. The other switches on the line go into the unit. See [docs/systemd.md](../docs/systemd.md). |

Exit codes: 0 after a requested stop, 1 when the server could not start (for
example, a port is already in use), 2 when the switches or
the configuration file were invalid.

### The configuration file

Everything a server can be told is a line in `smtpserver.json`. DANE, the
inbound checks, the DNS blocklists, the reports, the limits and the queue are set there alone. Write one, with what you
know already as switches:

```sh
dotnet run --project SMTPServerCLI -- --hostname mail.example.org --local-domain example.org --write-config > SMTPServerCLI/config/smtpserver.json
```

It is JSON with comments. Every setting is in it with what it does, and those at
their default are commented out:

```jsonc
{
  "hostname": "mail.example.org",
  "localDomains": ["example.org"],

  "listen": {
    "port": 25,
    "submissionPort": 587,
    "implicitTlsPort": 465
  },
  "outbound": {
    // Hold a server to the key its domain publishes in TLSA records (DANE, RFC 7672).
    "dane": true
  },
  "reports": {
    "dmarc": true
  },
  "limits": {
    "maxMessageSize": 52428800
  }
}
```

A default is replaced by the file, and the file by a switch. A setting that does
not exist, or a value that makes no sense, ends the start with exit code 2 and
says what would be right; nothing is ignored. The file is read at the start:
restart the server after a change. Paths in it are relative to the file.

If there is a password in it, take it away from others (`chmod 600`); the server
warns if they can read it. Under systemd, the file can stay root's alone, see
[docs/systemd.md](../docs/systemd.md).

That mail is relayed for accounts only is not a setting: without it, the server
would be an open relay.

## Typing at it

Once the server is up, the console shows a prompt (`smtp@<hostname>> `). The
log scrolls past above the prompt without breaking the line being typed.

- **Tab** completes commands and their arguments: subcommands, account names,
  queue ids and stored messages.
- **Up/Down** step through the history.
- `quit`, **Ctrl+C** or a service manager's SIGTERM stop the server. Ctrl+C
  also cancels a command that is still running. A stop that comes while the
  server is still starting takes effect as soon as it has started.

The server stops accepting connections, lets running sessions finish and leaves
the outbound queue on disk for the next start.

| Command | What it does |
|---------|--------------|
| `help` | Lists the commands. |
| `status` | Shows uptime, the outbound queue (pending / deferred / in delivery / failed / delivered), the number of stored messages, the accounts, the certificate with its last renewal error, and the log level. |
| `config` | Prints the banner again: ports, build, folders, certificate, DKIM, outbound route and reporting. |
| `user [list]` | Lists the accounts and the SASL mechanisms each can use. Accounts with a well-known password are flagged. |
| `user add <name> [<password>]` | Adds an account. Without a password, one is generated and shown once. |
| `user passwd <name> [<password>]` | Gives an account a new password. Without a password, one is generated and shown once. |
| `user remove <name>` | Removes an account. |
| `user pin <name> <thumbprint>` | Lets a client certificate authenticate the account with `AUTH EXTERNAL`. The thumbprint is SHA-1 or SHA-256 hex, with or without colons; openssl's whole output line is fine too. |
| `user unpin <name> <thumbprint>` | Unpins it again. `*` removes the "any certificate" of older files. |
| `alias [list]` | Lists the addresses accounts have beside the one of their own name. |
| `alias add <address> <account>` | Gives an account an address: mail for it is accepted, and the account may send as it. `*@example.org` is every address of the domain that is nobody else's. |
| `alias remove <address> [<account>]` | Takes it away, from one account or from all. |
| `queue [list]` | Lists what waits to go out, including deferred mail, with its next attempt and last error. |
| `queue failed` | Lists what gave up (the newest 50). |
| `queue show <id>` | Shows one queue entry in full: envelope, subject, attempts, remote MX and its last answer. Tab completes the id, and a unique prefix is enough. |
| `queue flush` | Retries everything that is deferred, now. |
| `queue remove <id>` | Drops a pending entry. No bounce is sent. |
| `mailbox [list [<count>]]` | Shows the newest received messages (default 20). Each line has the envelope, subject and the SPF/DKIM/DMARC results, and the DNS blocklists that name the sending server. A message with blind recipients is listed once for those in To and Cc, and once for each of them. |
| `mailbox show <message>` | Prints a stored message (up to 200 lines). |
| `mailbox delete <message>` | Deletes a stored message. |
| `dns [records]` | Prints the DNS records this server needs: MX, A/AAAA, PTR, SPF, DKIM, DMARC, TLS-RPT, and DANE/TLSA when the certificate is one given with `--certificate`. The DKIM record is computed from the key the server actually signs with and is split into 255-character strings. |
| `dns check` | Looks those records up through the server's own resolver and reports which are missing. It also checks whether the published DKIM key matches the server's key. |
| `testmail <to> [<from>]` | Queues a short DKIM-signed test message to an external address. Read SPF, DKIM and DMARC from the recipient's "show original". |
| `log [debug\|info\|warning\|error\|off]` | Shows or changes how much of the log the console shows. In an SSH session it changes only that session's log. |
| `who` | Lists who is signed in over SSH: account, address, key and since when. |
| `history`, `quit` / `exit` | From Styx's command line. |

When the server runs under systemd, from a script, or with its output
redirected, there is no prompt. It simply runs until SIGTERM, and the console
shows only the log. The command line is then reached over SSH.

## Typing at it over SSH

The same command line is served over SSH, on `127.0.0.1:22525` by default.
This is how you reach it on a server started by systemd, which has no console.
You get the same commands, Tab completion, history and log above the line being
typed. `quit`, `exit` or Ctrl+D end the session; the server keeps running.

Only the command line is served: no shell of the machine, no files, no tunnels.
Sign-in is by **public key only**. The SSH accounts are separate from the SMTP
accounts in `users.txt`: an SMTP account may send mail, an SSH account may run
the server. That way the password of a mail client is never a way into the
console.

To let yourself in, start once with your public key:

```sh
dotnet run --project SMTPServerCLI -- --authorize-ssh-key alice=path/to/id_ed25519.pub
```

The key is written to `config/ssh/authorized/alice`, a file in OpenSSH's
`authorized_keys` format, and stays there for later starts. You can also edit
that file by hand; it is read again at every sign-in. Options such as `from=`,
`no-pty` and `expiry-time=` are honoured; a line with an option the server
cannot enforce is refused rather than half-honoured.

Then connect:

```sh
ssh -p 22525 alice@localhost
```

From another machine, use a tunnel (`ssh -L 22525:127.0.0.1:22525 you@mail.example.com`)
or start with `--ssh-any`. The first connection shows the server's host key;
compare it with the fingerprint in the banner (`SSH` line). The host key is
generated on the first start and kept in `config/ssh/ssh_host_ed25519_key`.

Each session has its own log level (`log`), and the server's log names who did
what: `'alice' over SSH from 127.0.0.1:51682 added the account 'bob'.` Sign-ins,
failed attempts and refused requests are logged as well. With no account
having a key, SSH listens and lets nobody in.

### Adding a command

A command is one file in [`CLI/CLICommands/`](CLI/CLICommands/), and nothing
needs to be registered. Any class in this assembly that implements Styx's
`ICLICommand` and has a constructor taking an `SMTPCLI` is found and registered
automatically. Through `cli.Server` (an [`SMTPServerInstance`](SMTPServerInstance.cs))
a command can reach the settings, the queue, the accounts, the DNS client and the
log. [`LogCommand.cs`](CLI/CLICommands/LogCommand.cs) is the smallest example.

## Folders

When run from a checkout, both folders are next to this project, regardless of
the directory you start from. A published server uses the current directory
instead. `--config` and `--mailstore` override either location.

| Folder | Contents | Committed? |
|--------|----------|------------|
| [`config/`](config/) | TLS certificate, DKIM keys and SSH host key, generated on the first start, the public keys of the SSH accounts (`config/ssh/authorized/`), what `--acme` fetched (`config/acme/`), and `smtpserver.json`. | **Git-ignored**: private keys. Back it up. |
| `mailstore/` | Received `.eml` files, the outbound queue (`queue/pending`, `queue/failed`, `queue/delivered`), `users.txt`, `aliases.txt` and the reporting state. | **Git-ignored**: runtime data, including credential hashes. |

Under Linux and macOS, everything the server writes is its own account's alone
(files 0600, folders 0700). Keys and `users.txt` left open by an older version
are closed at the start; of a mail store that others can look into, it warns.

## User accounts

Accounts live in `mailstore/users.txt`. Each line has a SHA-256 password hash
for PLAIN/LOGIN, SCRAM-SHA-256 credentials, and optional client-certificate
thumbprints for SASL `EXTERNAL`. The server re-reads the file whenever it
changes, so the `user` command takes effect at the next AUTH without a restart.

On the first start the CLI writes the file itself, with the single account
`admin` and a random password. Without this step, Hermod would write a file
without any accounts, and nobody could submit or relay. An existing file is left
alone. Older Hermod versions wrote demo accounts with published passwords
(`admin` / `user` = `test123`, `demo` = `demo`) into it; accounts that still
have one of those passwords are flagged in the banner and by `user list`.

A client certificate authenticates an account only if its **thumbprint**
(SHA-1 or SHA-256) is listed for that account. The CLI checks this with
[`PinnedCertificateUserStore`](PinnedCertificateUserStore.cs), which reads the
thumbprints the same way `user list` shows them; Hermod's own store does the
same since Hermod #104. Neither the certificate's name nor a CA counts: the
TLS handshake proves only that the client holds the key of exactly this
certificate.

To let a client sign in with its certificate (`AUTH EXTERNAL`), take its
fingerprint and pin it at the command line:

```bash
openssl x509 -in client.pem -noout -fingerprint -sha256
```

```text
user pin alice sha256 Fingerprint=3F:9A:...:C2
```

The server asks every TLS client for a certificate (STARTTLS and implicit
TLS), but does not require one: a client without a certificate goes on as
before, and is simply not offered `EXTERNAL`. A certificate is checked at
`AUTH`, not in the handshake, so an expired one is refused there with `535`.

Generated passwords are the safer choice. A password typed after `user add` or
`user passwd` stays in the command line's history until the server stops.

### Addresses

An account has the address of its name at every local domain: with
`--local-domain example.org`, `alice` gets the mail for `alice@example.org`, in
whatever case it is written. An account whose name is an address,
`carol@example.net`, has that one alone. Everything else is an alias, kept in
`mailstore/aliases.txt`:

```text
alias add info@example.org alice
alias add *@example.org admin
```

The second is a catch-all: what is nobody else's at `example.org`. A recipient at
a local domain that is nobody's is refused at `RCPT` with `550 5.1.1`, so that
whoever mistyped an address hears of it. Accepted without an account are
`postmaster`, which RFC 5321 asks for, and the addresses reports come to
(`dmarc-reports@` and `tls-reports@` the hostname, where that is a local domain).

The same addresses are the ones an account **sends as**. Signed in as `alice`,
`MAIL FROM`, `From:` and `Sender:` have to be `alice@example.org` or one of the
account's aliases; anything else is refused with `550 5.7.1`. An alias may be at a domain that
is not local, for somebody who sends as an address they have elsewhere:

```text
alias add alice@elsewhere.example alice
```

All mail is stored in the one mail store; the addresses decide what is accepted.

## A certificate from Let's Encrypt

```sh
dotnet run --project SMTPServerCLI -- --hostname mail.example.org --local-domain example.org --acme --acme-agree-tos
```

- The hostname has to lead to this server in the DNS, and port 80 has to be
  reachable from the Internet: Let's Encrypt asks there whether the name is
  yours. The server answers that question on port 80 and nothing else. Where it
  cannot bind 80, forward the port and name the other one with `--acme-port`.
- **Try it first** with `--acme-directory letsencrypt-staging`. Its certificates
  are trusted by nobody, but failed attempts do not count against the rate limits
  of the real one. Each authority has a folder of its own in `config/acme/`, so
  the test certificate is not taken for the real one.
- The server starts at once with its self-signed certificate and presents the new
  one from the next connection on. It renews without a restart, when the
  authority suggests it. `status` shows until when it is valid, and what went
  wrong if a renewal failed; then the server tries again by itself.
- A certificate for more names is `acme.names` in the configuration file.
- Every renewal brings a new key, so do not publish a TLSA record (DANE) for it.

## Refusing what fails DMARC

A domain can ask in DNS that mail in its name be refused when neither SPF nor DKIM
vouches for it (`p=reject`). By default the server does not refuse a message for
that alone: it takes it, and marks it with `X-DMARC-Quarantine: true`. A mailing
list often breaks the signature of what its members write, and is no forger, which
is why [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989#section-7.4) tells
receivers not to. What the domain's SPF record disowns as well (`-all`) is refused
in any case.

Where nobody reads mailing lists, have all of it refused, in the
[configuration file](#the-configuration-file):

```jsonc
{
  "checks": {
    "dmarcReject": true
  }
}
```

- The sending server then gets `550 5.7.1`, and `config` says so under *inbound checks*.
- **Mail from mailing lists gets lost**, when its author's domain says `p=reject`
  and the list changes the message but keeps the author in `From:`. A list may also
  take the recipient off after such refusals.
- Mail to the postmaster is taken and marked all the same, so that somebody
  refused by mistake can write to you.
- It needs `checks.dmarc`, which is on by default. Without it, the server does not
  start.

## DNS blocklists

A DNS blocklist says of an address whether spam comes from it. None is asked
unless you name one in the [configuration file](#the-configuration-file):

```jsonc
{
  "blocklists": {
    "zones":  ["zen.spamhaus.org"],
    "action": "mark"
  }
}
```

- **Start with `mark`**, the default: all mail is taken, and what a listed client
  sent has an `X-DNSBL` header with the list and its answer. `mailbox` shows it as
  `[listed: zen.spamhaus.org=127.0.0.4]`. When nothing is marked that you want,
  change to `reject`: a listed client then gets `554` at `RCPT`, except for mail
  to the postmaster.
- **Use a name server of your own.** Many lists refuse questions that come through
  a public one, such as 8.8.8.8. The server notices a list that names every
  address, warns in the log and does not use it, so it then protects from
  nothing. The server asks the name servers of the machine.
- **Mind the terms.** Spamhaus, for example, is free for small, non-commercial
  use alone.
- **A key in the zone stays here.** Some lists give you a zone of your own, such
  as `<key>.zen.dq.spamhaus.net`. It is asked as it is, and called
  `zen.dq.spamhaus.net` in the answer to the client, in the mail, in the log and
  by `config`. A part of 16 or more letters and digits alone is taken for a key;
  a shorter one is shown.
- Nobody is asked about an account that is signed in, nor about loopback and
  private addresses. Behind a proxy or a port-forward that hides the client's
  address, a list is of no use.
- A list that does not answer within `timeoutSeconds` (5) names nobody.

## Running on a real Internet server

1. **Set its identity.** Either start with `--hostname mail.example.com
   --local-domain example.com --port 25 --submission-port 587
   --implicit-tls-port 465`, or put the same into the
   [configuration file](#the-configuration-file).
2. **Bind the privileged ports.** Ports 25, 587 and 465 are below 1024. Under
   systemd, the socket unit from `--systemd-socket` binds them and hands them
   over, so the server needs no privilege at all (step 7). Otherwise give it
   `CAP_NET_BIND_SERVICE`, or put a port-forward in front of the default ports.
3. **Use a real TLS certificate** for the MX hostname: `--acme --acme-agree-tos`
   [fetches one](#a-certificate-from-lets-encrypt) and renews it. Or pass one of
   your own as PKCS#12 with `--certificate` and `--certificate-password`.
4. **Publish DNS.** `dns` prints the records for this server, and `dns check`
   confirms they are published. The background on each record is in the
   [DNS setup guide](../README.md#dns-setup-guide).
5. **Use a static IP with a matching PTR** (FCrDNS). Open the firewall for ports
   25/587/465 inbound (80 as well for `--acme`) and 25 outbound, or use `--smarthost`. Make sure the IP is
   not on a blocklist. To ask such lists about others, see
   [DNS blocklists](#dns-blocklists).
6. **Test it.** Send a message with `testmail you@gmail.com` and check
   *Show original*.
7. **Run it as a service.** The server writes its own units: put
   `--systemd-unit` after the switches of step 1 for the service, and
   `--systemd-socket` for the socket unit that binds 25, 587 and 465:

   ```sh
   /opt/smtpservercli/SMTPServerCLI --hostname mail.example.com --local-domain example.com \
       --port 25 --submission-port 587 --implicit-tls-port 465 --systemd-unit \
     | sudo tee /etc/systemd/system/smtpservercli.service
   /opt/smtpservercli/SMTPServerCLI --port 25 --submission-port 587 --implicit-tls-port 465 --systemd-socket \
     | sudo tee /etc/systemd/system/smtpservercli.socket
   sudo systemctl daemon-reload
   sudo systemctl enable --now smtpservercli.socket smtpservercli.service
   ```

   The service runs as a user of its own, keeps its folders in
   `/var/lib/smtpservercli`, and takes the ports from systemd without any
   privilege. Under systemd there is no prompt. The server logs to the journal
   and stops on SIGTERM. Its command line is reached with
   `ssh -p 22525 <account>@localhost` on the machine; see
   [Typing at it over SSH](#typing-at-it-over-ssh). The whole walkthrough -
   building, the SSH key, the first password, updating, removing - is in
   [docs/systemd.md](../docs/systemd.md).

## Tests and CI

```sh
dotnet test SMTPServerCLITests
```

[`SMTPServerCLITests/`](../SMTPServerCLITests/) covers the switches, the
configuration file, `users.txt`, aliases and the certificate lookup, a
certificate fetched from Hermod's test authority, DNS blocklists, the SSH accounts, a stop during
the start, and the server itself: started on
free ports in a temporary folder, sent a message over SMTP, typed at through
its commands and Tab completion, and signed in to over SSH with Hermod's own
client. Nothing in it depends on name servers elsewhere.

[CI](../.github/workflows/ci.yml) builds the whole solution and runs these tests
on Windows and Debian 13, for every push and pull request. On Debian it also
starts the program the way systemd does: no terminal, output into a file. It
then checks that both SMTP ports greet with `220`, that SSH answers, and that
SIGTERM stops the server with exit code 0, and that no file it wrote is open to
other users. A second start runs under
`systemd-socket-activate`, which hands over the ports the way a `.socket` unit
does: every SMTP port has to greet from the socket it was handed.

CI tests the libraries under `libs/` at the commits this repository pins: Hermod,
and Styx, MetrologicalCBOR.NET and TOTP.NET, which it is built on and which are
looked for in the folder beside it. A
[nightly run](../.github/workflows/nightly.yml) builds and tests against the
newest commit of their `master` instead, so that an API that changed under the
server shows up the night it changed. It commits nothing; its summary says how
far each library is ahead of its pin.

## Status

This is an RFC-conformant reference implementation, **not** a hardened
production MX. Against spam it has DNS blocklists and nothing else, and it has
not been security-audited. Before exposing it
to untrusted mail, read the
[production-readiness section](../README.md#production-readiness--limitations).

## License

Apache License 2.0. See [`LICENSE`](../LICENSE).
