# SMTPServerCLI as a systemd service

These steps set up the SMTP server on a Linux machine with systemd. It then:

* starts at boot and is restarted if it crashes,
* gets ports 25, 465 and 587 from systemd, so it needs neither root nor a
  capability for them,
* keeps those ports bound while it restarts or is updated,
* writes its log into the journal.

The commands below are for that Linux machine.


## What the service does

* **Its own user and files.** It runs as a user made for it
  (`DynamicUser=yes`) and sees the rest of the system read-only. The
  certificate, the DKIM and SSH keys, `users.txt`, `aliases.txt`, received mail
  and the queue are in `/var/lib/smtpservercli`, which belongs to the service alone.
* **The ports.** With the socket unit, systemd binds the SMTP ports and hands
  the listening sockets over when the server starts (socket activation). The
  server takes each by its port, binds none of them itself, and says so in the
  journal and the banner (`port 25, handed over by systemd`). Without the
  socket unit, the server binds them itself, with `CAP_NET_BIND_SERVICE`.
* **No password in the journal.** The password a first start makes up goes
  into `/var/lib/smtpservercli/first-start.txt` instead (step 5).
* **No prompt.** systemd gives the server no terminal. Its command line is
  served over SSH, on 127.0.0.1 port 22525 by default, for accounts with a key.
* **Ready when it is.** The unit is `Type=notify`: the server tells systemd
  `READY=1` once its ports are bound and its queue runs, not merely once the
  process started. Until then `systemctl start` waits, and so do units ordered
  after this one. `systemctl status` shows its status line,
  `Accepting mail on port 25`.
* **Stopping.** `systemctl stop` sends SIGTERM. The server stops accepting,
  lets the sessions end and exits with 0 - also when it is told to while it is
  still starting.


## 1. Build it

The build needs the .NET 11 SDK. Build on any machine that has it; the target
machine needs only the .NET 11 runtime.

```
git clone --recurse-submodules https://github.com/Vanaheimr/SMTPServerCLI.git
cd SMTPServerCLI
dotnet publish SMTPServerCLI --configuration Release --runtime linux-x64 --self-contained false --output publish/smtpservercli
```

Use `--runtime linux-arm64` for an ARM machine, and `--self-contained true` for
a machine without the .NET runtime.

Copy the result to the target machine:

```
sudo mkdir -p /opt/smtpservercli
sudo cp -r publish/smtpservercli/. /opt/smtpservercli/
```


## 2. Bring your SSH key

The command line over SSH lets in only accounts with a key. Put the public key
where the service can read it:

```
sudo mkdir -p /etc/smtpservercli
sudo cp ~/.ssh/id_ed25519.pub /etc/smtpservercli/admin.pub
sudo chmod 644 /etc/smtpservercli/admin.pub
```

The SSH account names are the server's own. They are not the SMTP accounts in
`users.txt`.


## 3. Write the service unit

`--systemd-unit` writes the unit to stdout instead of starting the server.
Every other switch on the same command line ends up on its `ExecStart=` line,
with relative paths made absolute. Unless a switch says otherwise,
`--config` and `--mailstore` point into `/var/lib/smtpservercli`.

```
/opt/smtpservercli/SMTPServerCLI \
    --hostname mail.example.com --local-domain example.com \
    --port 25 --submission-port 587 --implicit-tls-port 465 \
    --authorize-ssh-key admin=/etc/smtpservercli/admin.pub \
    --systemd-unit \
  | sudo tee /etc/systemd/system/smtpservercli.service
```

Instead of the switches, a configuration file can say all of it, and what has no
switch besides: DANE, reports, limits.

```
/opt/smtpservercli/SMTPServerCLI \
    --hostname mail.example.com --local-domain example.com \
    --port 25 --submission-port 587 --implicit-tls-port 465 \
    --write-config \
  | sudo tee /etc/smtpservercli/smtpserver.json
sudo /opt/smtpservercli/SMTPServerCLI \
    --config-file /etc/smtpservercli/smtpserver.json \
    --authorize-ssh-key admin=/etc/smtpservercli/admin.pub \
    --systemd-unit \
  | sudo tee /etc/systemd/system/smtpservercli.service
```

The file can be root's alone (`sudo chmod 600`), which it should be with a
password in it: the unit has systemd read it and give the service a copy
(`LoadCredential=`). After a change to it, `sudo systemctl restart smtpservercli`
is enough - unless it changes a port, the certificate file or the mail store,
which are in the units as well: write those again. Use `--config-file` in step 4
too.

Add `--listen any` for a server whose MX name has an AAAA record: it then
listens on IPv6 as well. Look at the unit before you go on. The comments at its
top say the same as this page, in short.


## 4. The ports: systemd binds them, or the server does

There are two ways, and the first is better.

**a) Socket unit.** systemd binds the three SMTP ports and hands them to the
server. `--systemd-socket` writes the unit. Give it the same switches as in
step 3, so that both units name the same ports:

```
/opt/smtpservercli/SMTPServerCLI \
    --port 25 --submission-port 587 --implicit-tls-port 465 \
    --systemd-socket \
  | sudo tee /etc/systemd/system/smtpservercli.socket
```

It writes one `ListenStream=` per port and address, `0.0.0.0` by default, and
for `--listen any` `[::]` as well. `BindIPv6Only=ipv6-only` keeps each socket
to its own family, so an IPv4 client is seen as itself, not as
`::ffff:a.b.c.d`. That is the address SPF and the blocklists are asked about.

The server needs no capability then, and the two `CAP_NET_BIND_SERVICE` lines
of the service unit can go - except with `--acme`, for port 80 (step 6). While the server restarts, connections wait in
the sockets instead of being refused.

A socket the server does not take, because it is on a port none of the
switches names, is a warning in the journal. Write the units again when the
ports change.

**b) Without the socket unit.** The server binds the ports itself. The service
unit from step 3 grants it `CAP_NET_BIND_SERVICE` for any port below 1024.


## 5. Start it

With the socket unit:

```
sudo systemctl daemon-reload
sudo systemctl enable --now smtpservercli.socket smtpservercli.service
```

Without it:

```
sudo systemctl daemon-reload
sudo systemctl enable --now smtpservercli.service
```

Then check that it runs and answers:

```
systemctl status smtpservercli
journalctl -u smtpservercli -f
nc localhost 25
```

`nc` shows the greeting, `220 mail.example.com ESMTP ...`; type `QUIT` to end
it.

The first start creates the SMTP account `admin` with a made-up password.
At a terminal, the banner shows it once. Under systemd, the banner goes into
the journal, which the groups `adm` and `systemd-journal` can read and which
is kept for months. So the password does not go there: the server writes it
to `first-start.txt` in its state directory, a file only the service can
read. Read it once, then delete it:

```
sudo cat /var/lib/smtpservercli/first-start.txt
sudo rm /var/lib/smtpservercli/first-start.txt
```

Then sign in with your key, and set the passwords you want there:

```
ssh -p 22525 admin@127.0.0.1
```

At that prompt, `status`, `queue`, `user` and `dns` work as at a terminal.
`dns` prints the records to publish for this server.


## 6. A real certificate

The first start generates a self-signed certificate. For one from Let's Encrypt,
add `--acme --acme-agree-tos` to the switches in step 3, or set `acme.enabled`
and `acme.agreeToTerms` in the configuration file. The second says that you agree
to its terms of service, https://letsencrypt.org/repository/.

Let's Encrypt asks on port 80 whether the hostname is yours. The server binds
that port itself, also with the socket unit, which is for the SMTP ports. So the
service unit written with `--acme` has `CAP_NET_BIND_SERVICE`; leave it in.
Nothing else may listen on port 80, and the firewall has to let it through.

Try with `--acme-directory letsencrypt-staging` first. `systemctl start` does not
wait for the certificate: until it comes, the server presents the self-signed
one. The journal says when it came, and `status` at the prompt until when it is
valid. Renewals need no restart.

For a certificate of your own, give the service a PKCS#12 file it can read with
`--certificate` and `--certificate-password` in step 3.


## Updating

```
sudo systemctl stop smtpservercli.service
sudo cp -r publish/smtpservercli/. /opt/smtpservercli/
sudo systemctl start smtpservercli.service
```

What the server keeps in `/var/lib/smtpservercli` stays across updates. With
the socket unit, the SMTP ports stay bound during the update.

If the switches changed, write the units again, as in steps 3 and 4. A
service unit written before the server said `READY=1` has `Type=simple`; it
still works, but write it again for `Type=notify`. Units written now also do not
restart a server whose configuration makes no sense (exit code 2). Then run
`sudo systemctl daemon-reload`.


## Removing it

```
sudo systemctl disable --now smtpservercli.service smtpservercli.socket
sudo rm /etc/systemd/system/smtpservercli.service /etc/systemd/system/smtpservercli.socket
sudo systemctl daemon-reload
sudo rm -rf /opt/smtpservercli /etc/smtpservercli
```

The received mail and the keys stay in `/var/lib/private/smtpservercli` until
you delete them yourself.


## Under the hood

The server does not use libsystemd. It reads what sd_listen_fds(3) reads:

* [SystemdSockets](../SMTPServerCLI/Systemd/SystemdSockets.cs) takes the
  sockets of a `.socket` unit. `LISTEN_PID` has to name this process,
  `LISTEN_FDS` says how many descriptors there are, from 3 up, and
  `LISTEN_FDNAMES` what they are called. The variables are removed once read
  and the descriptors closed on exec, so a process the server starts takes
  nothing. Each socket goes to the port it is bound to.
* Hermod's SMTP server accepts on them:
  `SMTPServerConfig.InheritedMtaSockets`, `InheritedSubmissionSockets` and
  `InheritedImplicitTlsSockets` take the place of binding a port, and
  `Stop()` leaves them open for the next start.
* [SystemdService](../SMTPServerCLI/Systemd/SystemdService.cs) does what
  sd_notify(3) does: one datagram to `NOTIFY_SOCKET` - a path, or `@` and the
  name of an abstract socket - with `READY=1` and a `STATUS=` once the server
  has started, and `STOPPING=1` when it stops.
* [SystemdUnit](../SMTPServerCLI/Systemd/SystemdUnit.cs) writes the units for
  `--systemd-unit` and `--systemd-socket`.

CI starts the server under `systemd-socket-activate` on Debian 13, which hands
over sockets the way systemd does, and checks that every SMTP port greets from
a socket it was handed and that SIGTERM ends it with 0.

CI also installs both units under a real systemd - PID 1 of a Debian 13
container - with [systemd-unit.sh](../.github/scripts/systemd-unit.sh), with
and without the socket unit. It checks that `systemctl start` returns once the
server said `READY=1` and the port greets at once, that the status line is
there, that nothing the server wrote is open to other users, that
`first-start.txt` is 0600 and its password not in the journal, and that
`systemctl stop` ends the server with 0. The run with the socket unit takes its
settings from a configuration file only root can read. Locally, with Docker:

```
dotnet publish SMTPServerCLI --configuration Release --runtime linux-x64 --self-contained true --output publish/smtpservercli
bash .github/scripts/systemd-unit.sh publish/smtpservercli
```
