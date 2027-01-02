# Hermod SMTP Server & Client

A from-scratch SMTP server and outbound client. The protocol stack **lives in the
[Vanaheimr Hermod](https://github.com/Vanaheimr/Hermod) library** under namespace
`org.GraphDefined.Vanaheimr.Hermod.SMTP` (folder `Hermod/SMTP/`), replacing
Hermod's previous SMTP-server implementation; this repository is the thin CLI
([`SMTPServerCLI/`](SMTPServerCLI/README.md)) that wires and runs it — a
self-contained, config-in-code server instance with an interactive command line
(Tab completion, accounts, queue, mailbox, DNS records). Pieces that only make sense when
running an inbound server — the listener, per-connection session, SASL auth,
connection rate-limiting, mailbox/user storage, and inbound TLS-RPT ingestion —
live in the child namespace `org.GraphDefined.Vanaheimr.Hermod.SMTP.Server`;
everything reusable (DKIM/SPF/DMARC/ARC/DANE/TLS-RPT engines, the outbound
client + queue) stays in `…SMTP`, and the typed message model (`EMail`, the
builders, addresses) is in `org.GraphDefined.Vanaheimr.Hermod.Mail`. It implements the modern SMTP
stack — ESMTP, STARTTLS, implicit TLS, SASL AUTH, SPF, DKIM, DMARC, ARC,
MTA-STS, DANE, TLS-RPT, DSN, MT-PRIORITY — with a strong focus on RFC-correct
behaviour, cross-validated against independent reference implementations and live
domains. On the message side it composes and parses OpenPGP/MIME (sign/encrypt +
inbound verify/decrypt), read receipts (MDN), and message importance/priority.

> **Looking for the standards list?** For a per-RFC support reference — every SMTP,
> TLS, and email-authentication specification with its support level and how it was
> validated — see [`Hermod/SMTP/README.md`](https://github.com/Vanaheimr/Hermod/blob/master/Hermod/SMTP/README.md)
> in the Hermod library (locally: [`libs/Hermod/Hermod/SMTP/README.md`](libs/Hermod/Hermod/SMTP/README.md)).
> This document is the operational guide (architecture, configuration, DNS,
> deployment, API examples); how to run and drive the server itself is in
> [`SMTPServerCLI/README.md`](SMTPServerCLI/README.md).

> ### ⚠️ Status: RFC-conformant reference implementation — not a hardened production MX
>
> The **protocol layer** is implemented correctly and tested. It can send and
> receive mail between known hosts and, with a real certificate and correct DNS,
> on an experimental domain. It is **not** ready to be a primary Internet-facing
> MX for untrusted mail without the work listed under
> [Production readiness](#production-readiness--limitations) — most importantly:
> the only anti-spam measure is asking DNS blocklists, and the code has not been security
> audited. Read that section before deploying.

---

## Contents

- [Architecture](#architecture)
- [Supported SMTP / ESMTP](#supported-smtp--esmtp)
- [Authentication (SASL)](#authentication-sasl)
- [Transport security (TLS)](#transport-security-tls)
- [Email authentication (SPF / DKIM / DMARC)](#email-authentication-spf--dkim--dmarc)
- [DNS blocklists](#dns-blocklists)
- [Message handling](#message-handling)
- [Standards conformance](#standards-conformance)
- [Testing & reference implementations](#testing--reference-implementations)
- [Configuration & running](#configuration--running)
- [DNS setup guide](#dns-setup-guide)
- [Deployment](#deployment)
- [Production readiness & limitations](#production-readiness--limitations)
- [Not implemented / roadmap](#not-implemented--roadmap)

---

## Architecture

All components below live in the Hermod library under `Hermod/SMTP/` (paths in
the table are relative to that folder); only the runnable instance
([`SMTPServerCLI/`](SMTPServerCLI/README.md) — `Program.cs`, `Configuration.cs`,
the wiring in `SMTPServerInstance.cs` and the command line in `CLI/`) sits in
this repository.

| Component | File (under `Hermod/SMTP/`) | Purpose |
|-----------|------|---------|
| `SMTPServer` | `SMTPServer.cs` | TCP listeners for the MTA (25), submission (587) and implicit-TLS submission (465) ports |
| `SMTPSession` | `SMTPSession.cs` | Per-connection state machine, command handling, DATA/BDAT |
| `SMTPLineReader` | `SMTPLineReader.cs` | CR LF-only line reader: bare CR/LF refused (`RejectBareLineEndings`), the SMTP-smuggling defence |
| `SmtpAuthManager` + handlers | `SmtpAuthManager.cs`, `*AuthHandler.cs` | SASL PLAIN / LOGIN / SCRAM-SHA-256 / EXTERNAL |
| `IUserStore` / `FileUserStore` | `IUserStore.cs`, `FileUserStore.cs` | Accounts from `<mailstore>/users.txt` (the CLI wraps it, see [Authentication](#authentication-sasl)) |
| `ConnectionTracker` | `ConnectionTracker.cs` | Per-IP connection, auth-attempt and message rate limits (`RateLimitConfig`) |
| `DNSVerifier` | `DNSVerifications/DNSVerifier.cs` | SPF, DKIM, DMARC, MX/A/AAAA/PTR — all via the Hermod `DNSClient` |
| `DkimSigner` + `DkimCanonicalization` | `DNSVerifications/` | RFC 6376 signing / shared canonicalizer |
| `SpfMacros` | `DNSVerifications/SpfMacros.cs` | RFC 7208 §7 macro expansion |
| `MailAddressParser` | `MailAddressParser.cs` | RFC 5322 From/To address parsing |
| `MailSender` | `MailSender.cs` | MTA outbound entry point for typed `EMail`/`EMailEnvelop` (Hermod.Mail builders): `SendAsync` = queued "letter" delivery; `SendDirectAsync` = synchronous direct-to-MX with a per-domain `SendResult` |
| `ISMTPSubmissionClient` / `SMTPSubmissionClient` / `NullMailer` | `SMTPSubmissionClient/` | Submission (RFC 6409) client: an app hands a typed message to one configured submission server (587/465, STARTTLS/implicit TLS + SASL AUTH incl. SCRAM-SHA-256), synchronous, returns a `MailSentStatus` (or a detailed `SMTPSendResult` via `SendWithResult`) — the interface an app injects for transactional mail (used by Hermod's HTTP API) |
| `SMTPOutboundClient` | `SMTPOutboundClient.cs` | MX lookup, STARTTLS, DKIM signing, relay (raw-string `SendAsync` is `internal`) |
| `IMailQueue` / `FileMailQueue` / `QueueProcessor` / `BounceHandler` / `RetryCalculator` | root | Persistent outbound queue (priority-ordered, `<mailstore>/queue/{pending,failed,delivered}`), retries, DSN failure/delay/success reports |
| `EMail` + builders + `OpenPGP` | `EMail/` (namespace `Hermod.Mail`), `../BouncyCastle/OpenPGP*.cs` | Typed message model: HTML/text/multipart/attachments, OpenPGP sign/encrypt + inbound verify/decrypt (RFC 3156), read receipts (RFC 8098), importance (RFC 2156) |
| `Dsn*` / `MtPriority` | `Dsn*.cs`, `RecipientDsn.cs`, `MtPriority.cs` | DSN request + report generation (RFC 3461/3464) and MT-PRIORITY (RFC 6710) parse/format |
| `FileMailStorage` / `MdnGeneratingMailStorage` | `MailStorage/` | Stores inbound mail as `.eml` files, one for the recipients in To and Cc and one for each blind one; optionally answers read-receipt requests |
| `RequireTlsHandler` | `RequireTlsHandler.cs` | REQUIRETLS (RFC 8689) on `MAIL FROM` |
| `MtaStsResolver` | `MtaStsResolver.cs`, `MtaStsPolicy.cs`, `MtaStsMode.cs` | RFC 8461 policy fetch (DNS TXT + HTTPS) |
| `DaneResolver` + `DaneAuthenticator` | `DaneResolver.cs`, `DaneAuthenticator.cs`, `DaneResult.cs`, `DaneStatus.cs` | RFC 7672 DNSSEC-validated TLSA lookup + certificate matching |
| `TlsRptResolver` + `TlsRptAggregator` + `TlsRptReportService` | `Reporting/TlsRpt*.cs` | RFC 8460 SMTP TLS Reporting (outbound TLS success/failure aggregate reports) |
| `TlsRptIngestor` | `Reporting/TlsRptIngestor.cs` | RFC 8460 inbound report ingestion (decompress + parse TLS reports we receive) |
| `DmarcReportService` + `DmarcAggregator` | `Reporting/` | Aggregate (RUA, RFC 9990) + failure (RUF/ARF, RFC 9991) report generation |
| `ArcValidator` + `ArcSealer` + `ArcChain` | `Arc/` | RFC 8617 Authenticated Received Chain validation and sealing |

All DNS lookups (TXT, MX, A/AAAA, PTR, MTA-STS, TLSA + DNSSEC RRSIG/DNSKEY/DS)
go through the injected Hermod `DNSClient` — there are no `nslookup`/`dig`
subprocesses or `System.Net.Dns` lookups in the active code.

---

## Supported SMTP / ESMTP

**Commands:** `HELO`, `EHLO`, `STARTTLS`, `AUTH`, `MAIL FROM`, `RCPT TO`,
`DATA`, `BDAT`, `RSET`, `NOOP`, `QUIT`, `VRFY` (returns `252`, does not verify).

**EHLO extensions advertised:**

| Extension | RFC | Notes |
|-----------|-----|-------|
| `SIZE` | [RFC 1870](https://www.rfc-editor.org/rfc/rfc1870) | Advertised with the configured max (default 25 MB) |
| `8BITMIME` | [RFC 6152](https://www.rfc-editor.org/rfc/rfc6152) | 8-bit content accepted |
| `PIPELINING` | [RFC 2920](https://www.rfc-editor.org/rfc/rfc2920) | Command groups processed in order; buffered reader is pipeline-safe |
| `SMTPUTF8` | [RFC 6531](https://www.rfc-editor.org/rfc/rfc6531) | Internationalized email; UTF-8 preserved end-to-end |
| `ENHANCEDSTATUSCODES` | [RFC 2034](https://www.rfc-editor.org/rfc/rfc2034) | `x.y.z` codes on responses |
| `CHUNKING` (`BDAT`) | [RFC 3030](https://www.rfc-editor.org/rfc/rfc3030) | Binary-safe, dot-stuffing-free transfer |
| `DSN` | [RFC 3461](https://www.rfc-editor.org/rfc/rfc3461) | `ENVID`, `RET`, `NOTIFY`, `ORCPT` parsed; failure/delay/success reports generated |
| `MT-PRIORITY` | [RFC 6710](https://www.rfc-editor.org/rfc/rfc6710) | `MT-PRIORITY=` parsed from `MAIL FROM`; orders the outbound queue |
| `STARTTLS` | [RFC 3207](https://www.rfc-editor.org/rfc/rfc3207) | Advertised when a certificate is configured, until TLS is active |
| `REQUIRETLS` | [RFC 8689](https://www.rfc-editor.org/rfc/rfc8689) | Advertised only after STARTTLS |
| `AUTH` | [RFC 4954](https://www.rfc-editor.org/rfc/rfc4954) | Mechanisms depend on TLS state |

**Line/transfer correctness:**

- Dot-stuffing / de-stuffing on `DATA` per RFC 5321 §4.5.2.
- `BDAT` chunking (RFC 3030), binary-safe.
- Line-length limits (RFC 5321 §4.5.3.1): configurable command (default 1024)
  and text-line (default 2048) limits; over-long DATA lines are rejected only
  after the terminating `.` so the connection stays in sync.
- UTF-8 preserved on both the `DATA` and `BDAT` paths; CRLF forced independent
  of host OS.
- **PIPELINING** (RFC 2920): commands are read from a buffered reader and
  answered in order, so a client may send whole command groups
  (`MAIL`/`RCPT`/`DATA`) without waiting for each reply. Replies are flushed per
  command, so all responses preceding `DATA` are on the wire before the message
  body is read. Buffered plaintext is discarded across `STARTTLS`, preventing
  the pipelined plaintext-injection attack (RFC 3207 §4.2).

---

## Authentication (SASL)

Implemented in `SmtpAuthManager.cs` and the `*AuthHandler.cs` handlers per [RFC 4954](https://www.rfc-editor.org/rfc/rfc4954):

| Mechanism | RFC | Requires TLS | Notes |
|-----------|-----|:---:|-------|
| `PLAIN` | [RFC 4616](https://www.rfc-editor.org/rfc/rfc4616) | yes | Rejected in cleartext (`538`) |
| `LOGIN` | draft-murchison-sasl-login | yes | Rejected in cleartext |
| `SCRAM-SHA-256` | [RFC 7677](https://www.rfc-editor.org/rfc/rfc7677) | no | Password never transmitted; mutual auth |
| `EXTERNAL` | [RFC 4422](https://www.rfc-editor.org/rfc/rfc4422) | yes | Uses the TLS client certificate, matched to an account only by a pinned thumbprint (`user pin`). The server asks every TLS client for a certificate but does not require one, and offers `EXTERNAL` only to a client that presented one |

- Submission ports (587, 465) require authentication before a message is
  accepted, by `DATA` or `BDAT` (RFC 6409).
- Relay to non-local domains requires authentication (no open relay).
- A completed `AUTH` lasts for the session (`RSET` keeps it, a second `AUTH` is
  `503`), but not across `STARTTLS`: an `AUTH` from before the upgrade is
  discarded (RFC 3207 §4.2), and the client authenticates again inside TLS.
- Per-IP auth-attempt and connection rate limiting; a failed `AUTH` is answered
  only after `AuthFailDelayMs` (3 s) and counts towards the per-IP limit. Over IPv6
  the limits count for the /64, which is what one client usually has.

User store is a flat file (`<mailstore>/users.txt`) — SCRAM-SHA-256 credentials
(salted PBKDF2, which also checks PLAIN/LOGIN passwords), an SHA-256 hash Hermod
falls back to for accounts without them, and optional client-certificate
thumbprints (SHA-1 or SHA-256) for EXTERNAL. **Demonstration grade**; use a real
database/LDAP for production. The CLI writes the file itself on the first start
(one account, `admin`, with a random password shown once) and manages it with
its `user` command; it still flags accounts that carry the demo passwords
(`test123`, `demo`) that older Hermod versions wrote into a missing file. Its
`PinnedCertificateUserStore` accepts a client certificate only by a thumbprint
written down for the account - as Hermod's `FileUserStore` now does too - and
reads the thumbprints the way the `user` command shows them.

An account has the address of its name at every local domain, and more of them
from `<mailstore>/aliases.txt` (the `alias` command). A recipient at a local
domain that is nobody's is refused at `RCPT` with `550 5.1.1`
(`IRecipientValidator`). An account sends as its own addresses alone, in
`MAIL FROM` and in `From:` and `Sender:`; any other is `550 5.7.1`
(`ISenderValidator`, RFC 6409 §6.1).

---

## Transport security (TLS)

- **STARTTLS** (RFC 3207) on the MTA (25) and submission (587) ports, TLS 1.2 / 1.3.
  After the upgrade the server discards what it learned from the client in
  cleartext (§4.2): the mail transaction and a completed `AUTH`. The client
  sends `EHLO` again; its TLS client certificate, part of the negotiation, stays.
- **Implicit TLS** (RFC 8314) on the submission port **465**: the connection is
  TLS from the first byte, with no plaintext `STARTTLS` upgrade (so no
  downgrade-stripping window). The port is only bound when a certificate is
  configured; disable it with `SMTPServerConfig.EnableImplicitTls = false`. On this port
  `STARTTLS` is not advertised (already encrypted) and cleartext-sensitive AUTH
  (`PLAIN`/`LOGIN`) is available immediately. Both STARTTLS and implicit TLS
  share one handshake path (`SMTPSession.EstablishTlsAsync`).
- **Inbound** certificate: fetched from Let's Encrypt, or another ACME
  certificate authority ([RFC 8555](https://www.rfc-editor.org/rfc/rfc8555)),
  and renewed while the server runs (`--acme`); or loaded from a PKCS#12 file.
  Without either, a self-signed one is generated, which is for testing.
- **Outbound** certificate validation is **policy-aware**
  (`SMTPOutboundClient.ValidateServerCertificate`):
  - *Opportunistic TLS* ([RFC 7435](https://www.rfc-editor.org/rfc/rfc7435),
    the default MTA→MTA case): a bad certificate is logged but accepted —
    encryption still beats cleartext.
  - *Enforced TLS* (MTA-STS `enforce`, REQUIRETLS, `RequireStartTls`, or the
    `RequireValidCertificate` flag): the certificate must chain to a trusted
    root and match the MX host name (RFC 8461 §4.1); otherwise the handshake is
    refused and delivery is **deferred**, never downgraded.
- **MTA-STS** ([RFC 8461](https://www.rfc-editor.org/rfc/rfc8461)): policy is
  fetched via `_mta-sts` TXT + `https://mta-sts.<domain>/.well-known/mta-sts.txt`;
  MX hosts are filtered against the policy in enforce mode.
- **DANE** ([RFC 7672](https://www.rfc-editor.org/rfc/rfc7672) / [RFC 6698](https://www.rfc-editor.org/rfc/rfc6698),
  opt-in with `outbound.dane` in the configuration file): before delivering to an MX, `DaneResolver`
  (`DaneResolver.cs`) looks up `_25._tcp.<mx>` TLSA records and **DNSSEC-validates** them
  with Hermod's `DNSSECValidator` (full chain of trust to the IANA root).
  - *Secure* TLSA records → STARTTLS is **enforced** and the server certificate
    must match a record (`DaneAuthenticator`): usages DANE-EE(3) / DANE-TA(2),
    selectors full-cert / SPKI, matching exact / SHA-256 / SHA-512. A DANE match
    authenticates the certificate directly — no PKIX path or name check
    (RFC 7672 §3.1). PKIX-TA(0)/PKIX-EE(1) are ignored for SMTP.
  - *Bogus / indeterminate* DNSSEC → the destination is treated as broken and
    delivery is **deferred** (fail-closed), never downgraded.
  - No TLSA (or an unsigned zone) → DANE does not apply; delivery proceeds under
    the opportunistic / MTA-STS policy above.

  Enabling DANE sets the DNS client's EDNS **DO bit** so RRSIG/DNSKEY/DS records
  are returned. The `DNSSECValidator` performs real RRSIG signature verification
  (RSA-SHA1/256/512, ECDSA P-256/P-384, Ed25519/Ed448) and DS-based delegation
  walking; it is cross-checked against live signed zones (posteo.de, mailbox.org).
- **TLS-RPT** ([RFC 8460](https://www.rfc-editor.org/rfc/rfc8460), opt-in with
  `reports.tls`): the outcome of every outbound TLS session (success or
  a typed failure — `starttls-not-supported`, `certificate-not-trusted`,
  `validation-failure`, `dnssec-invalid`) is recorded per recipient domain and
  policy type (`sts` / `tlsa` / `no-policy-found`), except for those that
  deliver such a report. A background loop
  (`TlsRptReportService`) drains the aggregator once per interval and, for each
  domain that publishes a `_smtp._tls` policy with an `rua` mailto destination,
  builds the RFC 8460 §4 JSON, gzips it into an `application/tlsrpt+gzip`
  `multipart/report`, and enqueues it through the outbound queue (DKIM-signed).
  Counts are persisted so they survive a restart.

  The **inbound** direction (opt-in with `reports.tlsIngestion`) is handled by
  `TlsRptIngestor`: a message delivered to our `_smtp._tls` `rua` mailbox is
  detected (`report-type="tlsrpt"` / `application/tlsrpt` / `TLS-Report-Domain`),
  its `application/tlsrpt+gzip` (or `+json`) part is base64-decoded and gunzipped,
  the RFC 8460 §4 JSON is parsed, the raw report is stored under
  `<mailstore>/tls-reports-received/`, and a success/failure summary is logged.
  A report without a valid DKIM signature of its sender's domain is ignored, as
  §3 wants: anybody could have written it.
- **REQUIRETLS** ([RFC 8689](https://www.rfc-editor.org/rfc/rfc8689)): honored on
  `MAIL FROM` and carried to enforced outbound delivery, both for mail sent
  through `MailSender` (`EMailEnvelop.RequireTls`) and for inbound mail that is
  relayed, together with its DSN parameters (`ENVID`, `RET`, `NOTIFY`, `ORCPT`).
- **Null MX** ([RFC 7505](https://www.rfc-editor.org/rfc/rfc7505)): a recipient
  domain whose only MX is `0 .` gets no delivery attempt; the message bounces at
  once (`556 5.1.10`).

---

## Email authentication (SPF / DKIM / DMARC)

Inbound mail from unauthenticated senders is evaluated and the results are
written into an `Authentication-Results` header
([RFC 8601](https://www.rfc-editor.org/rfc/rfc8601)) and stored `X-*` metadata.

### SPF — [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208) ✅

- Mechanisms `all`, `ip4`, `ip6`, `a`, `mx`, `ptr` (deprecated per §5.5, but
  evaluated), `exists`, `include`; modifier `redirect`. The explanation of
  `exp=` is not fetched. Unknown mechanisms → `PermError`.
- Correct `include` result mapping (§5.2), dual-CIDR lengths, and the shared
  **10-DNS-lookup limit** (§4.6.4).
- **Macro expansion** (§7): `s l o d i p v h`, digit/`r`/delimiter transformers,
  `%% %_ %-`, uppercase URL-escaping. Validated against the RFC 7208 §7.4 vectors.
- Hard `-all` failures are rejected after the message has been received —
  at the end of `DATA` or `BDAT LAST` (`550 5.7.23`).

### DKIM — [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376) ✅ complete

- Signing and verification share one canonicalizer (`DkimCanonicalization`),
  operating on the **raw** message bytes so `simple` and `relaxed` are exact.
- Hashing over UTF-8 octets (fixes 8-bit/UTF-8 bodies); tag-aware `b=` removal;
  `h=` selected bottom-up per RFC 6376 §5.4.2; correct empty-body handling.
- A broken/absent signature is **advisory** (§6.1) — it does not by itself
  cause rejection; the result is recorded and left to DMARC.
- Outbound mail can be DKIM-signed (`rsa-sha256`, relaxed/relaxed by default).

### DMARC — [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989) ✅

RFC 9989, [9990](https://www.rfc-editor.org/rfc/rfc9990) (aggregate reports) and
[9991](https://www.rfc-editor.org/rfc/rfc9991) (failure reports) have replaced
RFC 7489.

- The policy record is looked up on the **`From:` (RFC5322.From) domain**, and
  from there by the **walk up the DNS** (§4.10), which also finds the
  organizational domain. `sp=` governs its sub-domains, `np=` those that do not
  exist. Also read: `p`, `adkim`, `aspf`, `psd` and `t`; `pct` is gone.
- **Identifier alignment is computed.** DMARC passes when SPF **or** DKIM
  produced a `pass` whose authenticated domain is aligned with the `From:` domain
  — relaxed (equal organizational domain, the default) or strict (`adkim=s`/
  `aspf=s`, exact match). SPF alignment uses the `MAIL FROM` domain; DKIM alignment
  uses the passing signature's `d=`.
- On failure a message is delivered with an `X-DMARC-Quarantine` marker, under
  `quarantine` **and under `reject`**: a receiver must not refuse a message for
  `p=reject` alone (§7.4), as every mailing list would lose mail by it. What is
  refused with `550` is a message whose SPF record disowns the client as well
  (`-all`), and which no DKIM signature of its author's domain vouches for. An
  operator who wants `p=reject` to refuse by itself says so with
  `checks.dmarcReject` in the configuration file
  (`SMTPServerConfig.RejectOnDmarcPolicy`; see
  [`SMTPServerCLI/README.md`](SMTPServerCLI/README.md#refusing-what-fails-dmarc)). In
  the test mode `t=y` a policy counts one level weaker.
- The **embedded Mozilla Public Suffix List** (`DNSVerifications/public_suffix_list.dat`;
  validated against all official `test_psl.txt` vectors) is asked only where there
  is no DMARC record.

**Reporting — opt-in (`EnableDmarcReporting`).** Off by default; a
receiver is not required to send reports.

- **Aggregate (RUA):** every DMARC-evaluated message is counted, grouped by policy
  domain and by source IP + authentication results (`Reporting/DmarcAggregator.cs`,
  persisted to `dmarc-reports/aggregate-state.json` so counts survive a restart).
  Once per interval (default 24 h) a report is generated as the XML of RFC 9990
  (`DmarcReportXml`), gzipped into a MIME message with the standard
  `receiver!domain!begin!end.xml.gz` attachment and `Report Domain: … Report-ID: …`
  subject, and enqueued through the normal outbound queue — which DKIM-signs it,
  so the report itself is DMARC-aligned.
- **Failure (RUF):** a separate opt-in (`EnableDmarcForensic`, privacy-sensitive).
  Failing messages produce an ARF report (RFC 6591) containing the offending
  message's **headers only**, rate-limited per domain.
- **External-destination consent (RFC 9990 §4):** before sending to an `rua`/`ruf`
  address outside the policy domain's organizational domain, a
  `<policy-domain>._report._dmarc.<dest>` `v=DMARC1` record is required, else the
  destination is skipped.

### ARC — [RFC 8617](https://www.rfc-editor.org/rfc/rfc8617) ✅

The Authenticated Received Chain lets a forwarder record the authentication
results it saw and cryptographically seal them, so a downstream receiver can
still trust them after SPF/DKIM break in transit.

- **Validation** (`Arc/ArcValidator.cs`) runs on every inbound message and the
  result is reported as `arc=pass|fail|none` in `Authentication-Results`. It
  verifies the newest `ARC-Message-Signature` against the message, verifies every
  `ARC-Seal`, and enforces the cv chain (i=1 → `none`, i>1 → `pass`). The AMS is a
  DKIM-style signature, so it reuses the shared DKIM canonicalizer; the AS signs
  the relaxed-canonicalized chain (`ArcChain.BuildSealSigningInput`).
- **Sealing** (`Arc/ArcSealer.cs`) adds a new ARC set (AAR + AMS + AS) extending
  the chain. It is provided as a component for a forwarding deployment; the server
  does not auto-seal originated mail (sealing is an intermediary function).
- Both directions are **cross-validated against Python `dkimpy`**: dkimpy verifies
  our 1- and 2-hop sealed chains as `cv=pass`, and our validator accepts a
  dkimpy-sealed message.

---

## DNS blocklists

[RFC 5782](https://www.rfc-editor.org/rfc/rfc5782), opt-in with `blocklists` in
the configuration file (`SMTPServerConfig.DnsBlocklists`). Whether a list names
the address of a client is asked once a connection, when it brings mail for a
local domain and is not signed in:

- `reject` refuses its recipients at `RCPT` with `554 5.7.1` - all but the
  postmaster (RFC 5321 §4.5.1). `mark` takes the mail and adds an `X-DNSBL`
  header.
- Any `A` record names the client (§6), whatever its value.
- A list that names its test entry `127.0.0.1` answers every name, and is not used
  (§5). A list that does not answer in time names nobody.

How to set it up is in
[`SMTPServerCLI/README.md`](SMTPServerCLI/README.md#dns-blocklists).

---

## Message handling

- **Trace headers:** each hop prepends a `Received:` header (RFC 5321 §4.4,
  RFC 3848 protocol names `ESMTP`/`ESMTPS`/`ESMTPA`/`ESMTPSA`), best-effort
  reverse DNS, and a `for` clause only for a single recipient (privacy).
- **Authentication-Results** (RFC 8601) above the `Received` header, with
  accurate `spf=… smtp.mailfrom=`, `dkim=… header.d=` (the signature's `d=`),
  and `dmarc=… header.from=` (the `From` domain).
- **Address parsing** (`MailAddressParser`): RFC 5322 display names, angle
  addresses, quoted local-parts, domain-literals, comments, groups, IDN/UTF-8,
  and comma-aware list splitting.
- **DSN / bounces** (RFC 3461/3464): failure/delay/**success** delivery-status
  notifications and `multipart/report` bounces; a sender can request notifications
  (`NOTIFY`/`RET`/`ENVID`, via `EMailEnvelop.Dsn`), which are emitted on
  `MAIL FROM`/`RCPT TO` only when the remote advertises DSN; null sender (`<>`)
  handled to avoid bounce loops. DSN parameters a client gives for mail the
  server then **relays** are parsed but not carried onto the queue yet.
- **Read receipts** (MDN, RFC 8098): a client can request one (the builder's
  `DispositionNotificationTo`) and generate one from a received `EMail`
  (`CreateReadReceipt`, see below).
- **Priority:** header-level `Importance` (RFC 2156) for the recipient's client,
  and transport-level `MT-PRIORITY` (RFC 6710) — advertised in EHLO, parsed from
  `MAIL FROM`, carried onto the relay, and used to **order the outbound queue**.
- **Outbound queue:** file-persistent, exponential-backoff retries, MX priority
  ordering, **MT-PRIORITY scheduling**, per-domain concurrency limits.

### Sending mail

Always **compose** with the rich `Hermod.Mail` builders (HTML, multipart,
attachments, OpenPGP) — those produce a typed `EMail`/`EMailEnvelop`. Then choose
**how** it leaves the host by the *delivery guarantee you need*, not by topology:

| Mode | API | Semantics — what you get back | "Accepted now" means |
|------|-----|-------------------------------|----------------------|
| **① Letter** | `MailSender.SendAsync` | Fire into the queue; delivered eventually in the background; failures surface **later** as a DSN bounce to the sender | *(nothing synchronous — you learn of failure via a bounce)* |
| **② Submission** | `ISMTPSubmissionClient.Send` (`SMTPSubmissionClient`) | Synchronous; hand the message to one configured submission server (587/465, STARTTLS + SASL AUTH) and get its verdict now (`MailSentStatus`) | *your outgoing server* accepted it — it still delivers onward later |
| **③ Hand-delivered** | `MailSender.SendDirectAsync` | Synchronous direct-to-MX; you get the **recipient MX's** verdict now (`SendResult` per domain) | *the recipient's mail server* accepted it right now |

Rule of thumb: **bulk/newsletter/notifications → ①**; **an app sending transactional
mail through its outgoing server (the usual case) → ②**; **you must know the
recipient's server took a critical mail (password / contract) this instant, and
your host may deliver directly → ③**.

```csharp
var mail = new HTMLEMailBuilder { Subject = "…", HTMLText = "…", PlainText = "…" };
mail.From = SimpleEMailAddress.Parse("me@example.com");
mail.To   = (EMailAddress) SimpleEMailAddress.Parse("you@example.org");
mail.AddAttachment(pdfBytes, "rechnung.pdf", MailContentTypes.application_octet__stream);  // default: text/plain

// ① Letter — queue; a running QueueProcessor does MX/TLS/DANE delivery, bounces on failure.
await new MailSender(mailQueue, logger).SendAsync(mail);

// ② Submission — hand to my configured outgoing server (STARTTLS + AUTH), know its verdict now.
ISMTPSubmissionClient smtp = new SMTPSubmissionClient(
    DomainName.Parse("smtp.example.com"), IPPort.Parse(587),
    Login: "app", Password: "…", UseTLS: TLSUsage.STARTTLS, DNSClient: dnsClient);
var r2 = await smtp.Send(mail);                    // NullMailer for tests / no-mail
if (r2 != MailSentStatus.ok) { /* InvalidLogin, ConnectionClosed, Timeout, MessageSizeExceeded, TLSUnavailable, … */ }

// …or the detailed result: final reply + enhanced status + per-recipient verdicts.
var d2 = await smtp.SendWithResult(mail);          // implicitly reduces to MailSentStatus
if (!d2.IsSuccess) { /* d2.StatusCode, d2.EnhancedStatusCode, d2.Response, d2.Attempts */ }
foreach (var r in d2.Recipients)                   // r.Address, r.StatusCode, r.EnhancedStatusCode, r.Accepted
    log($"{r.Address}: {(r.Accepted ? "accepted" : "rejected")} ({r.EnhancedStatusCode})");

// ③ Hand-delivered — direct to the recipient's MX, synchronous, per-domain verdict now.
var sender = new MailSender(mailQueue, logger, DirectDeliveryClient: outboundClient);
var r3 = await sender.SendDirectAsync(mail);
if (!r3.All(d => d.IsOk)) { /* d.TargetDomain, d.Result.ResponseCode, d.Result.ResponseText */ }
```

#### `SMTPSubmissionClient` vs. `SMTPOutboundClient` — two different SMTP roles

The stack has **two** SMTP-sending clients, and they are deliberately separate
types because they play the two distinct roles the SMTP architecture itself
defines (RFC 5321 §2.3.10, RFC 6409). They are *not* interchangeable, and the
naming now makes that explicit:

- **`SMTPSubmissionClient`** (implements `ISMTPSubmissionClient`; `NullMailer` is
  the no-op test double) is a **Message Submission Agent client (app → MSA,
  RFC 6409)**. Your application hands it a finished message and it delivers that
  message to **one configured, trusted submission server** (your outgoing mail
  server) — authenticating as *you*. It is what an app injects for transactional
  mail; Hermod's own HTTP API uses it.
- **`SMTPOutboundClient`** is a **relay engine (MTA → MTA)**. It takes an already-
  accepted message and pushes it toward the **recipient's** mail server: it does
  the MX lookup, applies the opportunistic/enforced-TLS + DANE + MTA-STS policy,
  DKIM-signs, and reports a per-domain verdict. It is driven by `MailSender` and
  the queue for modes ① and ③ above; you rarely call it directly.

| | `SMTPSubmissionClient` (submission, RFC 6409) | `SMTPOutboundClient` (relay, MTA→MTA) |
|---|---|---|
| **Role** | app → MSA (your outgoing server) | MTA → MX (the recipient's server) |
| **Peer** | *one* configured submission host | *many*, resolved per recipient domain |
| **Port** | 587 (STARTTLS) / 465 (implicit TLS) | 25 |
| **MX lookup** | no — the host is given | yes — MX/A per domain |
| **Authentication** | **required** — SASL AUTH as you (SCRAM-SHA-256 preferred, never cleartext) | none — MTAs don't authenticate to each other |
| **TLS policy** | mandatory before AUTH | opportunistic by default; enforced under MTA-STS / DANE / REQUIRETLS |
| **DKIM signing** | no (already trusted by the MSA) | yes (signs on the way out) |
| **DANE / MTA-STS** | not applicable | yes |
| **Verdict** | the MSA's reply now (`MailSentStatus` / detailed `SMTPSendResult`) | per-recipient-domain `SendResult` |
| **Who drives it** | your application, directly | `MailSender` + the outbound queue |

Mnemonic: a **submission** client *submits* your mail to your own server to send
on your behalf; an **outbound** (relay) client *relays* it the last hop to the
recipient. Modes ① and ③ are `SMTPOutboundClient` under the hood; mode ② is
`SMTPSubmissionClient`.

`SMTPSubmissionClient` additionally requests DSN/MT-PRIORITY/REQUIRETLS from the
envelope, detects a dropped or stalled connection immediately
(`MailSentStatus.ConnectionClosed` / `.Timeout`), retries only transient transport
failures, and runs fully-async I/O. In `STARTTLS` mode it never falls back to
cleartext: `STARTTLS` not offered or refused, data behind the server's `220`, or a
handshake that fails or does not complete within `CommandTimeout` ends the attempt
with `MailSentStatus.TLSUnavailable`, without retry. `Send` returns the coarse `MailSentStatus`;
`SendWithResult` returns a richer `SMTPSendResult` (final SMTP reply, RFC 3463
enhanced status, per-recipient `RCPT TO` verdicts, attempts, TLS/auth state,
runtime) that still implicitly reduces to `MailSentStatus` for legacy call sites.
The relay client's raw-string paths (`SMTPOutboundClient.SendAsync(string…)` and
hand-crafting a `QueuedMail`) are `internal`, so a caller cannot inject an
unchecked message string.

### Secure mail (OpenPGP / PGP-MIME, RFC 3156)

**Composing.** Set `SecurityLevel` on any builder; the key material comes from the
`EMailAddress` objects (`From.SecretKeyRing` + `Passphrase` to sign, each
recipient's `PublicKeyRing` to encrypt):

| `EMailSecurity` | Result | Fails if… |
|-----------------|--------|-----------|
| `none` | plaintext | — |
| `autosign` | sign *if a key is available*, else plaintext | never |
| `sign` | `multipart/signed` | no signing key / passphrase |
| `auto` | sign, and encrypt too *if every recipient has a public key*, else degrade | never |
| `encrypt` | `multipart/encrypted` (**always signed as well**) | no signing key, or any recipient lacks a public key |

There is deliberately **no encrypt-without-sign** mode — an encrypted-but-unsigned
mail has confidentiality but no authenticity (unverifiable sender). Encryption
addresses **all** `To` + `Cc` recipients (one session-key packet each), not just
the first.

**Receiving.** A parsed inbound `EMail` exposes the OpenPGP structure and the
verify/decrypt operations:

| Member | Returns | Purpose |
|--------|---------|---------|
| `IsPgpSigned` / `IsPgpEncrypted` | `bool` | cheap structural check (Content-Type only) |
| `VerifyPgpSignature(senderKey)` | `PgpSignatureVerification` | verify a `multipart/signed` mail |
| `DecryptPgp(recipientKey, passphrase)` | `EMailBodypart` | decrypt a `multipart/encrypted` mail |
| `DecryptAndVerifyPgp(recipientKey, passphrase, senderKey)` | `PgpDecryptionResult` | decrypt **and** verify the embedded signature in one pass |

`PgpSignatureVerification.Status` is `NoSignature`, `NoMatchingKey` (signature
present but no public key supplied for the signer), `Valid`, or `Invalid`; it also
carries `SignerKeyId`, `HashAlgorithm`, `CreationTime`, and `IsValid`.
`PgpDecryptionResult` is `{ EMailBodypart Body, PgpSignatureVerification Signature }`
— decryption depends only on the recipient key, so a wrong/absent sender key still
returns the plaintext but reports `NoMatchingKey`.

```csharp
var mail = EMail.Parse(rawLines);          // an inbound message

if (mail.IsPgpSigned)
{
    var v = mail.VerifyPgpSignature(senderPublicKey);
    // v.IsValid, v.Status, v.SignerKeyIdHex, v.HashAlgorithm, v.CreationTime
}

if (mail.IsPgpEncrypted)
{
    // "show it encrypted, then supply the key" — and, since our senders always
    // sign when they encrypt, verify authenticity in the same step:
    var r = mail.DecryptAndVerifyPgp(mySecretKey, passphrase, senderPublicKey);
    EMailBodypart plaintext = r.Body;       // the decrypted inner MIME part
    bool          authentic = r.IsSignatureValid;
    // (use DecryptPgp(...) instead if you only need the content, not the signature)
}
```

Signature verification runs against the **raw on-the-wire bytes** of the signed
MIME part (preserved as `EMailBodypart.RawContent` at parse time), per RFC 1847 —
not a re-serialization of the object model — so it is robust to header ordering,
whitespace, and boundary differences in third-party mail.

### Delivery & read receipts

**Delivery status notifications (DSN, RFC 3461/3464).** A sender may request
notifications by passing `DsnParameters` to the send facades; they are attached to
`MAIL FROM` (`RET`/`ENVID`) and `RCPT TO` (`NOTIFY`/`ORCPT`) **only if the receiving
server advertises the `DSN` extension**:

```csharp
await sender.SendAsync(new EMailEnvelop(mail) {
    Dsn = new DsnParameters(DsnNotify.Success | DsnNotify.Failure, DsnRet.Full, EnvId: "order-4711")
});
```

DSN, `MT-PRIORITY` and `REQUIRETLS` are **envelope (transaction) parameters** — they
travel on `MAIL FROM`/`RCPT TO`, have no header representation, and are invisible to
the recipient's mail client. They therefore live on the `EMailEnvelop`, not on the
`EMail` (whose header-level counterparts are `Importance` and
`Disposition-Notification-To`) and not on the send methods.

`DsnNotify` is a `[Flags]` enum (`Success`/`Failure`/`Delay`, or `Never`). The
receiving/relaying side emits the matching `multipart/report; report-type=delivery-status`
report and mails it back with a null return-path (loop-safe): a **failure** bounce
(default) or a **delay** warning, and — when `NOTIFY=SUCCESS` was requested — a
positive DSN with the RFC 3461-correct action:

- **`delivered`** when the message reaches a **local mailbox** (final delivery).
- **`relayed`** when it is handed to the **next hop** — but only if that hop does
  *not* advertise DSN; if it does, it owns the delivered notification and we don't
  duplicate it.

**Read receipts (MDN, RFC 8098).** A sender requests one via the builder's
`DispositionNotificationTo`; a receiving client detects and generates one from the
parsed `EMail`:

| Member | Purpose |
|--------|---------|
| `EMail.IsReadReceiptRequested` / `DispositionNotificationTo` | detect a request |
| `EMail.CreateReadReceipt(reportingAgent, disposition?, uaProduct?, includeOriginalHeaders?)` | build the MDN (returns null if none was requested) |

```csharp
if (incoming.IsReadReceiptRequested)
{
    var mdn = incoming.CreateReadReceipt(me);   // multipart/report; report-type=disposition-notification
    if (mdn is not null)
        await smtp.Send(mdn);                   // via ISMTPSubmissionClient, or MailSender for queued delivery
}
```

The MDN carries the RFC 8098 `message/disposition-notification` part
(`Disposition: automatic-action/MDN-sent-automatically; displayed`, `Final-Recipient`,
`Original-Message-ID`) and is stamped `Auto-Submitted: auto-replied` to prevent loops.
Generating an MDN is normally a **mail-client** concern. As a convenience, the local
delivery step can also do it automatically: `MdnGeneratingMailStorage` (an
`IMailStorage` decorator, enabled with `reports.readReceipts`) emits an
MDN per local recipient when a stored message requested one — reporting disposition
`processed` / automatic-action (a delivery agent handled it, it was not *displayed*).
This is opt-in and privacy-sensitive (RFC 8098 §2.1: automatic MDNs confirm a live
address and can loop). `SMTPServer` also accepts an injected `IMailStorage`.

### Priority

Two independent notions of priority:

- **Message importance** (RFC 2156) — a *display/handling* hint for the recipient's
  client. Set `Importance` (`Low`/`Normal`/`High`) on a builder; `High`/`Low` stamp
  the `Importance` / `Priority` / `X-Priority` / `X-MSMail-Priority` headers, and
  `EMail.Importance` reads them back (precedence Importance → X-Priority → X-MSMail-Priority).
- **Transport priority** (`MT-PRIORITY`, RFC 6710) — an integer `-9..9` (default 0,
  higher is more urgent) that drives **queue scheduling**. Pass `Priority` to the send
  facades; it is emitted on `MAIL FROM` only when the next hop advertises `MT-PRIORITY`,
  and the outbound queue delivers higher-priority mail first. The server advertises the
  extension, parses `MT-PRIORITY=` from inbound `MAIL FROM`, and carries it onto the relay.

```csharp
var b = new HTMLEMailBuilder { Subject = "Rechnung", HTMLText = "…", Importance = MailImportance.High };
…
await sender.SendAsync(new EMailEnvelop(b) { Priority = 4 });   // MT-PRIORITY=4; scheduled ahead of normal mail
```

---

## Standards conformance

| RFC | Title | Status |
|-----|-------|--------|
| 5321 | SMTP | ✅ core commands, trace, dot-stuffing, line limits |
| 5322 | Internet Message Format | ✅ address parsing (From/To) |
| 1870 | SMTP SIZE | ✅ |
| 6152 | 8BITMIME | ✅ |
| 6531 / 6532 | SMTPUTF8 / Internationalized headers | ✅ transport; header i18n partial |
| 2034 | Enhanced status codes | ✅ |
| 3030 | CHUNKING / BDAT | ✅ |
| 3207 | STARTTLS | ✅ |
| 3461 / 3464 | DSN | ✅ failure/delay/success; sender-requested `NOTIFY`/`RET`/`ENVID` |
| 8098 | MDN (read receipts) | ✅ request + generate from an `EMail` (client-side) |
| 6710 | MT-PRIORITY | ✅ EHLO/MAIL FROM + priority-ordered outbound queue |
| 2156 | Message importance (`Importance`) | ✅ header-level, build + parse |
| 4954 | SMTP AUTH | ✅ |
| 4616 / 7677 | PLAIN / SCRAM-SHA-256 | ✅ |
| 4422 | EXTERNAL | ✅ by the TLS client certificate, pinned thumbprints only |
| 6409 | Message submission | ✅ auth required on 587/465 for `DATA` and `BDAT` |
| 8689 | REQUIRETLS | ✅ on `MAIL FROM`, for `MailSender`, and on relay |
| 7505 | Null MX | ✅ immediate bounce |
| 8461 | MTA-STS | ✅ |
| 8460 | TLS-RPT (SMTP TLS Reporting) | ✅ outbound reports + inbound ingestion (opt-in) |
| 7208 | SPF (incl. macros §7) | ✅ complete |
| 6376 | DKIM | ✅ complete, cross-validated |
| 3156 / 1847 | OpenPGP/MIME (multipart/signed & /encrypted) | ✅ compose + inbound verify/decrypt; verifies raw on-wire bytes |
| 8601 | Authentication-Results | ✅ |
| 5782 | DNS blocklists | ✅ opt-in: refuse or mark, test entries checked |
| 7435 | Opportunistic security (TLS) | ✅ outbound cert policy |
| 9989 / 9990 / 9991 | DMARC (replace 7489) | ✅ walk up the DNS, alignment, `rua`/`ruf` report generation; `p=reject` alone refuses nothing, unless told to |
| 6591 | ARF (forensic reports) | ✅ (RUF) |
| 2920 | PIPELINING | ✅ |
| 8314 | Implicit TLS (port 465) | ✅ implicit-TLS submission |
| 8617 | ARC | ✅ chain validation + sealing, cross-validated with dkimpy |
| 6698 / 7672 | DANE / TLSA for SMTP | ✅ DNSSEC-validated TLSA pinning (opt-in), verified against live signed zones |
| 4033–4035 | DNSSEC validation | ✅ RRSIG/DS chain to IANA root (via Hermod `DNSSECValidator`) |

---

## Testing & reference implementations

Correctness is validated against **independent** implementations, the RFC
example vectors, and live domains — not just self-consistency. Each feature has a
throwaway harness (DKIM/ARC via Python `dkimpy`, PGP via GnuPG, and standalone
.NET projects for SPF macros, the Public Suffix List, DMARC reporting, DANE, and
TLS-RPT).

| Area | Reference / method |
|------|--------------------|
| **DKIM** | Cross-validated **both directions** with Python **[`dkimpy`](https://launchpad.net/dkimpy)**: dkimpy verifies our signature (incl. UTF-8), and our verifier accepts a dkimpy-signed message. Plus RFC 6376 §3.4.5 canonicalization vectors and sign↔verify roundtrips (ASCII/UTF-8, simple + relaxed) with tamper detection. |
| **SPF macros** | All **RFC 7208 §7.4** example vectors (25 assertions). |
| **DMARC / Public Suffix List** | All **78 official `test_psl.txt`** vectors from publicsuffix.org; alignment building-block checks (exact/relaxed/private-suffix); live-DNS end-to-end (`google.com`→fail/reject, `github.com`→fail/quarantine — real published policies). |
| **PGP / dot-stuffing** | Messages signed with **GnuPG** (`gpg` clearsign + PGP/MIME) delivered over `DATA` and `BDAT`; signatures re-verified after the server round-trip to prove byte-exact preservation. |
| **DNS** | Live queries via the Hermod **`DNSClient`** against real domains (gmail.com, google.com, `dns.google`, `one.one.one.one`). |
| **Address parser** | 20 unit assertions incl. the previously-broken cases (`user@localhost`, `user+tag@`, quoted local-parts, domain-literals, IDN, groups). |
| **Outbound TLS** | Tested against our own self-signed server: opportunistic → `Success 250`; strict → `TempFail 454`. |
| **Implicit TLS (465)** | A real `SslStream` client handshakes from the first byte, receives the `220` greeting and `EHLO` response over TLS, and confirms `STARTTLS` is not advertised while `AUTH PLAIN/LOGIN` is; the plaintext 587 port still advertises `STARTTLS`. |
| **PIPELINING** | A client sends `MAIL`/`RCPT`/`DATA` as one socket write (and, in a second test, the entire `EHLO`…`DATA`…body…`QUIT` session in a single write); all replies come back in order and both messages land on disk. |
| **DMARC reporting** | Aggregator grouping/counts + JSON persistence across restart; the full send pipeline (MIME + gzip + external-dest consent) through a fake queue; the gzipped attachment is gunzipped and the RFC 9990 XML is parsed and asserted (policy, per-row counts, alignment, `header_from`, `auth_results`); ARF forensic report structure + hourly rate limit. |
| **ARC** | Cross-validated **both directions** with Python **`dkimpy`**: dkimpy verifies our 1-hop and 2-hop sealed chains (`cv=pass`), and our validator accepts a dkimpy-sealed message. Plus self-tests: seal↔validate round-trip, 2-hop chain, body/seal tamper detection, and cv-chain enforcement. |
| **E-mail builders & OpenPGP** | 33 tests in `HermodTests/SMTP/EMailBuilderTests.cs` (RSA key rings generated in-test). Build side: HTML/Text × attachment × PGP matrix, each built, serialized and **re-parsed** (round-trip) with signatures cryptographically verified and the multipart tree reconstructed; all five `EMailSecurity` modes (incl. `autosign`/`auto` graceful degradation); encryption round-trips that actually **decrypt** back to the plaintext; multi-recipient encryption addressing (and decrypting for) every `To`. Inbound side: `IsPgpSigned`/`IsPgpEncrypted`, `VerifyPgpSignature` (Valid / tampered→Invalid / wrong-key→NoMatchingKey / unsigned→NoSignature / a hand-assembled *foreign* serialization verified via raw bytes), `DecryptPgp`, and `DecryptAndVerifyPgp`. This work uncovered and fixed several real bugs: three MIME re-parse bugs, `EMailSecurity.encrypt` silently sending plaintext, and encrypt addressing only the first `To`. |
| **Receipts, DSN & priority** | `MdnTests` (6): read-receipt request detection and RFC 8098 `multipart/report` generation (fields, re-parse, disposition types). `DsnTests` (13): the MAIL FROM / RCPT TO `NOTIFY`/`RET`/`ENVID`/`ORCPT` construction (only when the remote supports DSN), the sender facade threading the request onto the queued mail, and a success DSN queued back to the sender only when `NOTIFY=SUCCESS`. `PriorityTests` (13): `Importance` header emission/parse/precedence and MT-PRIORITY helpers plus an end-to-end `FileMailQueue` ordering check (enqueued `0,5,-3,9,2` → drained `9,5,2,0,-3`). |
| **DANE / DNSSEC** | Live TLSA lookups + full **DNSSEC chain validation** against real signed zones (`posteo.de`, `mailbox.org` → `Secure`/usable; `gmail.com` → no DANE); deterministic certificate-matcher tests (`3 1 1`/`3 1 2`/`3 0 0`/`3 0 1`, tamper → no match, PKIX-usage ignored, DANE-TA). This work exposed and fixed three DNSSEC-stack bugs in Hermod (missing EDNS DO bit, root-name wire-encoding FORMERR, unsupported RSA-SHA1). |
| **TLS-RPT (outbound)** | Record parsing, aggregation (successes + typed failures, MX aggregation), and RFC 8460 §4 JSON re-parsed and field-checked; live `_smtp._tls` lookup (`google.com`/`gmail.com` → real `rua`). |
| **TLS-RPT (inbound)** | Closed-loop ingestion: a gzipped `multipart/report` **and** an uncompressed `application/tlsrpt+json` both parse to the expected session/failure counts and persist; an ordinary message is not misdetected; `ParseJson` tolerates missing fields and rejects garbage. |

---

## Configuration & running

The bundled CLI runs as it is, without any configuration. A server's own
settings are kept in **`smtpserver.json`** in its configuration folder:
hostname, ports, local domains, certificate, DKIM, smarthost, DANE, reports,
rate limits and queue. `--write-config` prints one with every setting explained.
The most common ones can also be changed for a single start with a switch
(`--hostname`, `--local-domain`, `--port`, `--acme`, `--smarthost`, … — `-h`
lists them), which goes over the file and is written nowhere. There are no
environment variables.

Keys (a self-signed TLS certificate, the DKIM key pair, the SSH host key) are
generated on first run into `SMTPServerCLI/config/`, which git ignores. Back
them up, and do not commit them: this repository is public.

Once it runs, the server has a **command line** with Tab completion: `status`,
`config`, `user` (accounts), `alias` (their other addresses), `queue` (outbound queue), `mailbox` (received mail),
`dns` (the records to publish, and `dns check` whether they are), `testmail`,
`log`, `who`. Under systemd or with redirected output there is no prompt and it
simply runs until SIGTERM; the same command line is then reached **over SSH**
(`ssh -p 22525 <account>@localhost`, public keys only, accounts of their own),
built on Hermod's SSH server.

**See the CLI project's own guide —
[`SMTPServerCLI/README.md`](SMTPServerCLI/README.md)** — for the switches, the
commands, the configuration file, the `config/` vs `mailstore/` folder layout, user accounts, and a
production deployment walkthrough (privileged ports, certificate, systemd
unit). Running it under systemd - with the SMTP ports bound by a socket unit, so
that it needs no privilege for 25, 465 and 587 - is in
[`docs/systemd.md`](docs/systemd.md).

Ports default to 2525/2587/2465 so the server runs without root. The first
start creates one account, `admin`, with a random password that the banner shows
once — `user passwd admin` changes it.

### Run

```sh
git submodule update --init --recursive
dotnet run --project SMTPServerCLI
```

---

## DNS setup guide

To receive and authenticate mail for `example.com` from a host `mail.example.com`
at IP `192.0.2.10`, publish the following records. Replace names/IPs accordingly.

### 1. MX — where mail for the domain goes

```dns
example.com.            IN  MX   10 mail.example.com.
mail.example.com.       IN  A    192.0.2.10
mail.example.com.       IN  AAAA 2001:db8::10        ; if you have IPv6
```

### 2. PTR (reverse DNS) — set at your hosting/IP provider

```dns
10.2.0.192.in-addr.arpa. IN PTR mail.example.com.
```

The PTR **must** resolve back to a name that forward-resolves to the same IP
(FCrDNS) and should match your HELO name — Gmail/Outlook reject or spam-fold
senders without it.

### 3. SPF — authorize who may send for the domain

A single TXT record at the domain root:

```dns
example.com.  IN TXT "v=spf1 mx a:mail.example.com ip4:192.0.2.10 ~all"
```

- `mx` authorizes your MX hosts, `a:` / `ip4:` authorize specific hosts.
- Start with `~all` (softfail) while testing; move to `-all` (hardfail) once
  you're confident. Keep total DNS-lookup terms ≤ 10.

### 4. DKIM — publish the public key

On first run the server writes the key material to `config/dkim_<selector>.*`.
The `dns` command at the server's prompt prints the record to publish, computed
from the key it signs with and already split into character-strings (the
`.dns.txt` file has it too, as one string, for the domain it was generated for):

```dns
default._domainkey.example.com. IN TXT "v=DKIM1; k=rsa; p=MIIBIjANBgkq...QAB"
```

Long keys must be split into 255-char character-strings inside the TXT record.
The `d=` domain and `s=` selector in outgoing signatures must match this record.

### 5. DMARC — publish a policy (see the alignment caveat above)

```dns
_dmarc.example.com. IN TXT "v=DMARC1; p=none; rua=mailto:dmarc@example.com; adkim=r; aspf=r"
```

Start with `p=none` and a `rua` reporting address; only tighten to
`quarantine`/`reject` once SPF+DKIM are aligned and reports look clean.

### 6. MTA-STS (optional, recommended) — enforce TLS for inbound

```dns
_mta-sts.example.com.  IN TXT "v=STSv1; id=20260719T000000;"
```

Serve the policy over HTTPS at
`https://mta-sts.example.com/.well-known/mta-sts.txt`:

```
version: STSv1
mode: enforce
mx: mail.example.com
max_age: 604800
```

### 7. TLS-RPT (optional) — receive TLS negotiation reports

```dns
_smtp._tls.example.com. IN TXT "v=TLSRPTv1; rua=mailto:tls-reports@example.com"
```

Senders that support TLS-RPT (Google, Microsoft, …) will then send daily
aggregate reports about the success/failure of their TLS connections to your MX.
Point `rua` at a local mailbox and set `reports.tlsIngestion` in the configuration
file to have the server parse and store them under `<mailstore>/tls-reports-received/`.

### 8. DANE / TLSA (optional, **requires DNSSEC**) — pin your MX certificate

If your zone is DNSSEC-signed, you can publish a TLSA record so senders
authenticate your MX certificate via DANE (RFC 7672). For a typical
`3 1 1` record (DANE-EE, SubjectPublicKeyInfo, SHA-256):

```dns
_25._tcp.mail.example.com. IN TLSA 3 1 1 <sha256-hex-of-cert-SubjectPublicKeyInfo>
```

The record names one key, so it does not go with `--acme`, where every renewal
brings a new one: a record for the key before would have other servers refuse to
deliver to you.

This is independent of the server's **outbound** DANE support, which validates
*other* domains' TLSA records automatically when `outbound.dane` is set in the
configuration file (no records of your own needed for that).

### Verify your setup

At the server's prompt, `dns check` looks up the A/AAAA, MX, SPF, DMARC and DKIM
records through the same resolver the server uses and says which are missing —
and whether the published DKIM key is the one the server signs with. From any
shell:

```sh
dig +short MX      example.com
dig +short TXT     example.com                     # SPF
dig +short TXT     default._domainkey.example.com  # DKIM
dig +short TXT     _dmarc.example.com              # DMARC
dig +short TXT     _smtp._tls.example.com          # TLS-RPT
dig +short -x      192.0.2.10                      # PTR
```

Send a test message to a Gmail account — `testmail you@gmail.com` at the
server's prompt — and read the *Show original* →
`SPF/DKIM/DMARC: PASS` lines, or use a checker like mail-tester.com.

---

## Deployment

1. **Real TLS certificate** for `mail.example.com`: `--acme --acme-agree-tos`
   fetches one from Let's Encrypt and renews it. Try with `--acme-directory
   letsencrypt-staging` first. Or give one of your own as PKCS#12, with
   `--certificate <file.pfx> --certificate-password <pw>`.
2. **Bind to ports 25, 587 and 465**, and 80 for `--acme`. This needs elevated
   privileges or a capability/`setcap`; or run behind a port-forward, or under
   systemd (see [`docs/systemd.md`](docs/systemd.md)).
3. **Open the firewall** for 25/587/465 inbound (and 80 for `--acme`), and **25
   outbound** (many networks block outbound 25 — you then need a smarthost).
4. **Static IP with matching PTR** (see DNS guide) and not on any blocklist.
5. **Accounts:** keep the generated `admin` password or set a new one with
   `user passwd admin`; add one per sending client with `user add <name>`, or
   pin its client certificate with `user pin <name> <thumbprint>`. An account
   gets mail for `<name>@` every local domain; `alias add` gives it more
   addresses, `alias add *@example.com <name>` all that are nobody's. Rotate
   DKIM keys periodically (a new `--dkim-selector` gets a new key pair).
6. **Monitor** the queue (`status`, `queue`), the logs, and DMARC/TLS reports.

---

## Production readiness & limitations

Honest list of what stands between this and a production Internet MX:

- **Little against spam** — [DNS blocklists](#dns-blocklists) can be asked, and
  none is by default. There is no greylisting, SpamAssassin/rspamd integration,
  or reputation. An open MX is attacked immediately.
- **No mailbox access** — inbound mail is written as flat `.eml` files; no
  IMAP/POP for users to read it.
- **Self-signed inbound cert by default** — `--acme` or `--certificate` replaces
  it.
- **Not security-audited** — the parsers process untrusted Internet input. Hermod
  fuzzes them and the SMTP dialogue with random input in its tests, and checks
  that their time does not grow with the square of the input; there is no
  coverage-guided fuzzing, and nobody independent has reviewed them.
- **Operational gaps** — no metrics/alerting; queue durability is not
  battle-tested.
- **Header internationalization** (RFC 2047 encoded-words / RFC 6532) is only
  partially handled.

For anything beyond experiments, pair it with — or defer to — a hardened MTA
(Postfix, Exim) for the parts above, or treat this as the protocol/authentication
core it is designed to be.

---

## Not implemented / roadmap

- SPF `exp=` explanation strings.
- A real mailbox store (IMAP/POP or Maildir) and quota handling.
- Greylisting and content-based anti-spam.

---

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
