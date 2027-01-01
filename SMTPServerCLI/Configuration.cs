/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr Hermod <https://www.github.com/Vanaheimr/Hermod>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI
{

    /// <summary>
    /// The defaults of this SMTP server instance.
    ///
    /// What one server does differently is said in its smtpserver.json - see
    /// <see cref="ConfigurationFile"/> - or, for a single start, with a switch (-h lists them); there
    /// are NO environment variables to set on the host. Keys are generated on first run into the
    /// <c>config/</c> folder, which git ignores; see <see cref="ServerSettings.ConfigDirectory"/>.
    /// </summary>
    public static class Configuration
    {

        #region Identity & ports

        /// <summary>The public hostname — used in the SMTP banner, EHLO/HELO, Received headers, and as the DKIM/report default domain.</summary>
        public const String    Hostname               = "localhost";

        // Defaults are the non-privileged 2525/2587/2465 so the server runs anywhere without root.
        // For a real Internet-facing server change these to the standard 25 / 587 / 465 (needs elevated
        // privileges or a capability such as `setcap 'cap_net_bind_service=+ep'`, or a port-forward).
        /// <summary>MTA port (inbound mail from other servers). Production: 25.</summary>
        public const UInt16    Port                   = 2525;

        /// <summary>Message submission port (authenticated clients, STARTTLS). Production: 587.</summary>
        public const UInt16    SubmissionPort         = 2587;

        /// <summary>Implicit-TLS submission port (TLS from the first byte). Production: 465. Only bound when a certificate exists.</summary>
        public const UInt16    ImplicitTlsPort        = 2465;

        /// <summary>
        /// The addresses every one of these ports is bound on. "0.0.0.0" is every IPv4 address and "::"
        /// every IPv6 address - IPv6 only, so the two can be listed side by side; "127.0.0.1" keeps the
        /// server to this host. An MX whose name has an AAAA record should answer on IPv6 too.
        /// </summary>
        public static readonly String[]  ListenAddresses = [ "0.0.0.0" ];

        #endregion

        #region The command line over SSH

        /// <summary>
        /// Serve the command line over SSH as well - the way to reach it on a server started by
        /// systemd, which has no console to type at. Only accounts with a key in config/ssh/authorized/
        /// get in; with none, it listens and lets nobody in.
        /// </summary>
        public const Boolean   EnableSSH              = true;

        /// <summary>The SSH port of the command line. On the loopback only, unless --ssh-any.</summary>
        public const UInt16    SSHPort                = 22525;

        #endregion

        #region Local delivery & relay

        /// <summary>
        /// Domains delivered locally (stored as .eml). Mail to any other domain is treated as relay and
        /// requires authentication (see <see cref="RequireAuthForRelay"/>) — never an open relay.
        /// "localhost" and "localhost.localdomain" are always added.
        /// </summary>
        public static readonly String[]  LocalDomains = [ "localhost" ];

        /// <summary>Require authentication before relaying to non-local domains. MUST stay true to prevent an open relay.</summary>
        public const Boolean   RequireAuthForRelay    = true;

        /// <summary>Require authentication on the submission port (RFC 6409).</summary>
        public const Boolean   RequireAuthOnSubmission = true;

        #endregion

        #region Transport security (TLS)

        /// <summary>Refuse to accept mail until STARTTLS has been negotiated. Off by default so plaintext peers still interoperate.</summary>
        public const Boolean   RequireStartTls        = false;

        /// <summary>
        /// Password protecting the generated <c>config/server.pfx</c>. A self-signed certificate is
        /// generated on first run; have --acme fetch a real one for the MX hostname, or name one with
        /// --certificate, before exposing the server to the Internet. This password is in a public
        /// repository and protects nothing: who may read the file does.
        /// </summary>
        public const String    CertificatePassword    = "smtp-test-password";

        #endregion

        #region A certificate from Let's Encrypt (ACME, RFC 8555) — opt-in

        /// <summary>Fetch the certificate for the hostname, and renew it. Needs the port below, reachable from the Internet.</summary>
        public const Boolean   EnableAcme             = false;

        /// <summary>The certificate authority: "letsencrypt", "letsencrypt-staging" or the URL of an ACME directory.</summary>
        public const String    AcmeDirectory          = "letsencrypt";

        /// <summary>Where the authority asks whether the hostname is this server's (http-01). Always 80 on the Internet; another one is for a port-forward.</summary>
        public const UInt16    AcmePort               = 80;

        #endregion

        #region Inbound authentication checks (SPF / DKIM / DMARC)

        // False skips the check; the stored .eml then records "none" for it.
        public const Boolean   VerifyDkim             = true;
        public const Boolean   VerifySpf              = true;
        public const Boolean   VerifyDmarc            = true;

        /// <summary>
        /// Whether a message that fails DMARC is refused because its domain says p=reject. Off: a
        /// mailing list breaks the signature of its members' mail and is no forger, so a receiver
        /// "MUST NOT reject incoming messages solely on the basis of a "p=reject" policy" (RFC 9989
        /// section 7.4). Such a message is marked, as under p=quarantine.
        /// </summary>
        public const Boolean   RejectOnDmarcPolicy    = false;

        #endregion

        #region DNS blocklists (RFC 5782) — opt-in

        /// <summary>
        /// The lists asked whether they name the address of a client, e.g. zen.spamhaus.org. None by
        /// default: which one to trust, and whose terms to accept, is the operator's to decide.
        /// </summary>
        public static readonly String[]  BlocklistZones          = [];

        /// <summary>What a client gets that one of them names: its mail is marked, until somebody has seen whom that would hit.</summary>
        public const DnsBlocklistAction  BlocklistAction         = DnsBlocklistAction.Mark;

        /// <summary>How long a list is waited for. One that does not answer names nobody.</summary>
        public static readonly TimeSpan  BlocklistTimeout        = TimeSpan.FromSeconds(5);

        #endregion

        #region Outbound DKIM signing

        /// <summary>
        /// DKIM <c>d=</c> domain for outgoing mail. Null: the first local domain other than localhost -
        /// the domain the mail is from - and the hostname where there is none.
        /// </summary>
        public const String?   DkimDomain             = null;

        /// <summary>DKIM selector (<c>s=</c>). The public key must be published at <c>&lt;selector&gt;._domainkey.&lt;domain&gt;</c> — see <c>config/dkim_&lt;selector&gt;.dns.txt</c>.</summary>
        public const String    DkimSelector           = "default";

        #endregion

        #region Message limits

        public const Int32     MaxMessageSize         = 25 * 1024 * 1024;   // 25 MiB
        public const Int32     MaxRecipients          = 100;

        #endregion

        #region Outbound delivery / smarthost

        /// <summary>Prefer STARTTLS on outbound relay (opportunistic). </summary>
        public const Boolean   OutboundPreferStartTls = true;

        /// <summary>Require STARTTLS on outbound relay (refuse cleartext delivery). Off = opportunistic.</summary>
        public const Boolean   OutboundRequireStartTls = false;

        /// <summary>DANE/TLSA (RFC 7672): DNSSEC-validated certificate pinning for outbound delivery.</summary>
        public const Boolean   EnableDane             = false;

        /// <summary>Optional smarthost to relay all outbound mail through. Null = direct-to-MX delivery.</summary>
        public const String?   SmartHost              = null;
        public const UInt16    SmartHostPort          = 25;
        public const String?   SmartHostUsername      = null;
        public const String?   SmartHostPassword      = null;

        #endregion

        #region Receipts (MDN)

        /// <summary>Auto-generate a read receipt (MDN) on local delivery when the message requested one. Privacy-sensitive (RFC 8098 §2.1).</summary>
        public const Boolean   EnableAutoMdn          = false;

        #endregion

        #region DMARC reporting (RFC 9990, RFC 9991) — opt-in

        public const Boolean   EnableDmarcReporting   = false;
        public const Boolean   EnableDmarcForensic    = false;
        /// <summary>From/return-path for DMARC reports. Null → <c>dmarc-reports@&lt;hostname&gt;</c>.</summary>
        public const String?   DmarcReportEmail       = null;
        /// <summary><c>org_name</c> in DMARC reports. Null → the hostname.</summary>
        public const String?   DmarcReportOrgName     = null;

        #endregion

        #region SMTP TLS Reporting (RFC 8460) — opt-in

        /// <summary>Emit outbound TLS-RPT aggregate reports about our own outbound TLS sessions.</summary>
        public static readonly Boolean EnableTlsRptReporting = false;
        /// <summary>Ingest inbound TLS-RPT reports delivered to our reporting mailbox.</summary>
        public const Boolean   EnableTlsRptIngestion  = false;
        /// <summary>From/return-path for outbound TLS reports. Null → <c>tls-reports@&lt;hostname&gt;</c>.</summary>
        public const String?   TlsRptReportEmail      = null;
        /// <summary><c>organization-name</c> in outbound TLS reports. Null → the hostname.</summary>
        public const String?   TlsRptReportOrgName    = null;

        #endregion

        #region Connection rate limiting

        public const Int32     MaxTotalConnections          = 100;
        public const Int32     MaxConnectionsPerIp          = 10;
        public const Int32     MaxConnectionsPerIpPerMinute = 30;
        public const Int32     MaxAuthAttemptsPerIpPerHour  = 10;
        public const Int32     MaxMessagesPerIpPerHour      = 50;
        public const Int32     MaxInvalidCommands           = 5;
        public const Int32     AuthFailDelayMs              = 3000;

        #endregion

        #region Outbound queue processor

        public const Int32     MaxConcurrentDeliveries      = 10;
        public const Int32     MaxDeliveriesPerDomain       = 5;
        public const Boolean   SendDelayNotifications       = true;

        #endregion

        #region Session

        public static readonly TimeSpan  SessionTimeout      = TimeSpan.FromMinutes(5);
        public static readonly TimeSpan  ReportingInterval   = TimeSpan.FromHours(24);

        #endregion

    }

}
