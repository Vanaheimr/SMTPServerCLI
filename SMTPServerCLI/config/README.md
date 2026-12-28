# `config/` — keys and certificates

This folder holds the server's keys. They are **generated on the first start**, and
[git ignores them](../.gitignore): this repository is public, and a private key that is committed
is a private key that is published — for good, as the history keeps it. Only this README is tracked.

| File | What it is | Secret? |
|------|------------|---------|
| `server.pfx` | TLS certificate and private key for STARTTLS and implicit TLS, **self-signed** until you replace it. Its password (`Configuration.CertificatePassword`) is in the source and protects nothing; who may read the file does. | **yes** |
| `dkim_<selector>.private.pem` | The DKIM signing key. Keep it, or the DNS record you published no longer fits. | **yes** |
| `dkim_<selector>.public.pem` | Its public half. | no |
| `dkim_<selector>.dns.txt` | The `TXT` record for `<selector>._domainkey.<domain>`, for the domain the key was generated with. The `dns` command prints the current record, already split into 255-character strings. | no |
| `ssh/ssh_host_ed25519_key` | The SSH host key of the command line. Clients remember it; a new one looks to them like another machine. | **yes** |
| `ssh/ssh_host_ed25519_key.pub` | Its public half. | no |
| `smtpserver.json` | The settings of this server, if you wrote one: `--write-config` prints it. | if it holds a password |
| `acme/<authority>/` | What `--acme` fetched: the key of the account there (`account.pem`), the certificate (`fullchain.pem`) and its key (`privkey.pem`). | **yes** |
| `ssh/authorized/<account>` | The public keys an SSH account may sign in with, in OpenSSH's `authorized_keys` format. Written by `--authorize-ssh-key`, editable by hand. | no |

**Back it up.** What is lost here is generated anew, and then the DKIM record in the DNS, the
known SSH host key and any pinned TLS key no longer fit.

**Who may read it.** Under Linux and macOS everything the server writes, here and in `mailstore/`,
is its own account's alone (files 0600, folders 0700). Secrets an older version left open are closed
at the next start. Under Windows the files inherit the access list of this folder.

**If a key got out** — committed to a public repository, say — delete the file and start again: a new
one is generated. For DKIM, use a new `--dkim-selector` instead, publish its record, and then take
the old one out of the DNS.

To put this folder elsewhere, use `--config <dir>`.
