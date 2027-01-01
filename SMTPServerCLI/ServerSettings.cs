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

#region Usings

using System.Diagnostics.CodeAnalysis;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI
{

    /// <summary>
    /// What one start of the server runs with: the defaults of
    /// <see cref="Configuration"/>, what the configuration file says instead, and
    /// what the switches say instead of both.
    /// </summary>
    /// <remarks>
    /// Only what somebody plausibly wants to change for one run has a switch:
    /// who the server is, where it listens, where its files are, how it reaches
    /// the rest of the world and how much it says. Everything - rate limits,
    /// queue tuning, reports as well - has a line in the configuration file,
    /// see <see cref="ConfigurationFile"/>: that is where a server's settings
    /// are kept. Nothing a switch says is written anywhere.
    /// </remarks>
    public sealed class ServerSettings
    {

        #region Data

        private String?  dkimDomain;

        #endregion

        #region Identity & ports

        /// <summary>The public hostname: banner, EHLO, Received headers, the default DKIM and report domain.</summary>
        public String           Hostname                  { get; set; } = Configuration.Hostname;

        /// <summary>MTA port (inbound mail from other servers).</summary>
        public UInt16           Port                      { get; set; } = Configuration.Port;

        /// <summary>Message submission port (STARTTLS, authentication).</summary>
        public UInt16           SubmissionPort            { get; set; } = Configuration.SubmissionPort;

        /// <summary>Implicit-TLS submission port; only bound when there is a certificate.</summary>
        public UInt16           ImplicitTlsPort           { get; set; } = Configuration.ImplicitTlsPort;

        /// <summary>The addresses each of the ports above is bound on.</summary>
        public List<System.Net.IPAddress>  ListenAddresses  { get; set; } = [.. Configuration.ListenAddresses.Select(System.Net.IPAddress.Parse)];

        /// <summary>
        /// The listening sockets handed over, which take the place of binding a
        /// port: null for what systemd handed this process (none, without a
        /// .socket unit). Settable for the tests.
        /// </summary>
        public Systemd.SystemdSockets?     HandedOverSockets  { get; set; }

        /// <summary>
        /// Whether systemd started the server, and its state directory: null
        /// for what the environment says. Settable for the tests.
        /// </summary>
        public Systemd.SystemdService?     Service            { get; set; }

        /// <summary>Domains delivered locally, in the order given. "localhost" and "localhost.localdomain" are always added.</summary>
        public List<String>     LocalDomains              { get; set; } = [.. Configuration.LocalDomains];

        #endregion

        #region TLS

        /// <summary>
        /// A PKCS#12 file with the server's certificate and key. Null: the
        /// self-signed one generated into the configuration folder.
        /// </summary>
        public String?          CertificatePath           { get; set; }

        /// <summary>The password of the certificate file.</summary>
        public String           CertificatePassword       { get; set; } = Configuration.CertificatePassword;

        /// <summary>Refuse MAIL FROM before STARTTLS.</summary>
        public Boolean          RequireStartTls           { get; set; } = Configuration.RequireStartTls;

        #endregion

        #region A certificate from Let's Encrypt (ACME)

        /// <summary>Fetch the certificate, and renew it - see <see cref="ACMEService"/>.</summary>
        public Boolean          AcmeEnabled               { get; set; } = Configuration.EnableAcme;

        /// <summary>The certificate authority: "letsencrypt", "letsencrypt-staging" or the URL of an ACME directory.</summary>
        public String           AcmeDirectory             { get; set; } = Configuration.AcmeDirectory;

        /// <summary>Whether the operator agreed to the authority's terms of service. Never by default: only they can.</summary>
        public Boolean          AcmeAgreeToTerms          { get; set; }

        /// <summary>An e-mail address for the authority to write to; null for none.</summary>
        public String?          AcmeContact               { get; set; }

        /// <summary>The names the certificate is for; none for the hostname.</summary>
        public List<String>     AcmeNames                 { get; set; } = [];

        /// <summary>The port http-01 is answered on.</summary>
        public UInt16           AcmePort                  { get; set; } = Configuration.AcmePort;

        #endregion

        #region Inbound checks

        public Boolean          VerifySpf                 { get; set; } = Configuration.VerifySpf;
        public Boolean          VerifyDkim                { get; set; } = Configuration.VerifyDkim;
        public Boolean          VerifyDmarc               { get; set; } = Configuration.VerifyDmarc;

        /// <summary>Whether p=reject alone refuses a message, as it did by RFC 7489, in place of marking it.</summary>
        public Boolean          RejectOnDmarcPolicy       { get; set; } = Configuration.RejectOnDmarcPolicy;

        #endregion

        #region DNS blocklists

        /// <summary>The DNS blocklists (RFC 5782) asked about the address of a client that is not signed in; none: nobody is asked.</summary>
        public List<String>        BlocklistZones             { get; set; } = [.. Configuration.BlocklistZones];

        /// <summary>What a client gets that one of them names.</summary>
        public DnsBlocklistAction  BlocklistAction            { get; set; } = Configuration.BlocklistAction;

        /// <summary>How long a list is waited for.</summary>
        public TimeSpan            BlocklistTimeout           { get; set; } = Configuration.BlocklistTimeout;

        /// <summary>
        /// Whether they are asked about loopback and private addresses too. No
        /// list names those; settable for the tests, whose clients have no other.
        /// </summary>
        public Boolean             BlocklistPrivateAddresses  { get; set; }

        /// <summary>
        /// Whether a text can be the zone of a DNS blocklist.
        /// </summary>
        /// <remarks>
        /// Asked while the settings are read: a list that cannot be asked names
        /// nobody, and an URL in place of its zone would be a protection somebody
        /// believes in. The name asked is at most 253 characters long (RFC 1035
        /// 2.3.4), and an IPv6 address backwards takes 64 of them.
        /// </remarks>
        public static Boolean IsBlocklistZone(String Text)
        {

            var labels = Text.Split('.');

            return Text.Length   <= 253 - 64 &&
                   labels.Length >= 2        &&
                   labels.All(label => label.Length is > 0 and <= 63 &&
                                       label.All(c => Char.IsAsciiLetterOrDigit(c) || c is '-' or '_')) &&
                  !labels[^1].All(Char.IsAsciiDigit);

        }

        #endregion

        #region DKIM signing

        /// <summary>
        /// The DKIM d= domain: what --dkim-domain or <see cref="Configuration.DkimDomain"/>
        /// says, and otherwise the first local domain other than localhost -
        /// the domain the mail is from - or the hostname where there is none.
        /// </summary>
        /// <remarks>
        /// Not the hostname first: "--hostname mail.example.org --local-domain
        /// example.org" sends mail from example.org, and a signature for
        /// example.org is what DMARC aligns with, strictly as well as relaxed.
        /// </remarks>
        [AllowNull]
        public String           DkimDomain
        {

            get
                => DkimDomainAsSet ?? MailDomain;

            set
                => dkimDomain = value;

        }

        /// <summary>
        /// The same, or null where nothing names one.
        /// </summary>
        public String?          DkimDomainAsSet
            => dkimDomain ?? Configuration.DkimDomain;

        /// <summary>
        /// The first local domain other than localhost, or the hostname.
        /// </summary>
        public String           MailDomain
            => LocalDomains.Select(domain => domain.Trim().TrimEnd('.').ToLowerInvariant()).
                            FirstOrDefault(domain => domain.Length > 0 && domain is not "localhost" and not "localhost.localdomain")
               ?? Hostname;

        /// <summary>The DKIM s= selector.</summary>
        public String           DkimSelector              { get; set; } = Configuration.DkimSelector;

        /// <summary>
        /// Whether a text can be a selector - which is also a part of the names of the key files.
        /// </summary>
        public static Boolean IsDkimSelector(String Text)
            => Text.Length > 0 && Text.All(c => Char.IsAsciiLetterOrDigit(c) || c is '-' or '.');

        #endregion

        #region Outbound

        public String?          SmartHost                 { get; set; } = Configuration.SmartHost;
        public UInt16           SmartHostPort             { get; set; } = Configuration.SmartHostPort;
        public String?          SmartHostUsername         { get; set; } = Configuration.SmartHostUsername;
        public String?          SmartHostPassword         { get; set; } = Configuration.SmartHostPassword;

        /// <summary>Encrypt where the other server offers it.</summary>
        public Boolean          OutboundPreferStartTls    { get; set; } = Configuration.OutboundPreferStartTls;

        /// <summary>Deliver to nobody who does not.</summary>
        public Boolean          OutboundRequireStartTls   { get; set; } = Configuration.OutboundRequireStartTls;

        /// <summary>DANE for outgoing mail (RFC 7672).</summary>
        public Boolean          EnableDane                { get; set; } = Configuration.EnableDane;

        public Int32            MaxConcurrentDeliveries   { get; set; } = Configuration.MaxConcurrentDeliveries;
        public Int32            MaxDeliveriesPerDomain    { get; set; } = Configuration.MaxDeliveriesPerDomain;
        public Boolean          SendDelayNotifications    { get; set; } = Configuration.SendDelayNotifications;

        #endregion

        #region Limits

        public Int32            MaxMessageSize                { get; set; } = Configuration.MaxMessageSize;
        public Int32            MaxRecipients                 { get; set; } = Configuration.MaxRecipients;
        public Int32            MaxTotalConnections           { get; set; } = Configuration.MaxTotalConnections;
        public Int32            MaxConnectionsPerIp           { get; set; } = Configuration.MaxConnectionsPerIp;
        public Int32            MaxConnectionsPerIpPerMinute  { get; set; } = Configuration.MaxConnectionsPerIpPerMinute;
        public Int32            MaxAuthAttemptsPerIpPerHour   { get; set; } = Configuration.MaxAuthAttemptsPerIpPerHour;
        public Int32            MaxMessagesPerIpPerHour       { get; set; } = Configuration.MaxMessagesPerIpPerHour;
        public Int32            MaxInvalidCommands            { get; set; } = Configuration.MaxInvalidCommands;
        public Int32            AuthFailDelayMs               { get; set; } = Configuration.AuthFailDelayMs;
        public TimeSpan         SessionTimeout                { get; set; } = Configuration.SessionTimeout;

        #endregion

        #region Reports

        public Boolean          EnableDmarcReporting      { get; set; } = Configuration.EnableDmarcReporting;
        public Boolean          EnableDmarcForensic       { get; set; } = Configuration.EnableDmarcForensic;
        public String?          DmarcReportEmail          { get; set; } = Configuration.DmarcReportEmail;
        public String?          DmarcReportOrgName        { get; set; } = Configuration.DmarcReportOrgName;

        public Boolean          EnableTlsRptReporting     { get; set; } = Configuration.EnableTlsRptReporting;
        public Boolean          EnableTlsRptIngestion     { get; set; } = Configuration.EnableTlsRptIngestion;
        public String?          TlsRptReportEmail         { get; set; } = Configuration.TlsRptReportEmail;
        public String?          TlsRptReportOrgName       { get; set; } = Configuration.TlsRptReportOrgName;

        public TimeSpan         ReportingInterval         { get; set; } = Configuration.ReportingInterval;

        /// <summary>Answer requests for a read receipt when a message is stored (RFC 8098).</summary>
        public Boolean          EnableAutoMdn             { get; set; } = Configuration.EnableAutoMdn;

        /// <summary>From where DMARC reports are sent, and where 'dns' asks other servers to send theirs.</summary>
        public String           DmarcReportAddress
            => DmarcReportEmail  ?? $"dmarc-reports@{Hostname}";

        /// <summary>The same for TLS reports.</summary>
        public String           TlsRptReportAddress
            => TlsRptReportEmail ?? $"tls-reports@{Hostname}";

        #endregion

        #region Folders

        /// <summary>The configuration file these settings were read from; null for none.</summary>
        public String?          ConfigurationFilePath        { get; set; }

        /// <summary>Whether it holds a password.</summary>
        public Boolean          ConfigurationFileHasSecrets  { get; set; }

        /// <summary>The TLS certificate and the DKIM keys.</summary>
        public String           ConfigDirectory           { get; set; } = DefaultFolder("config");

        /// <summary>Received mail, the outbound queue, users.txt and the reporting state.</summary>
        public String           MailStoragePath           { get; set; } = DefaultFolder("mailstore");

        /// <summary>The accounts the server authenticates: users.txt in the mail store, where Hermod looks for it.</summary>
        public String           UsersFilePath
            => Path.Combine(MailStoragePath, "users.txt");

        /// <summary>The addresses accounts have beside their own name's: aliases.txt, next to users.txt.</summary>
        public String           AliasesFilePath
            => Path.Combine(MailStoragePath, "aliases.txt");

        #endregion

        #region The command line over SSH

        /// <summary>Whether the command line is served over SSH.</summary>
        public Boolean          SSHEnabled                { get; set; } = Configuration.EnableSSH;

        /// <summary>The port it is served on.</summary>
        public UInt16           SSHPort                   { get; set; } = Configuration.SSHPort;

        /// <summary>Every address rather than the loopback only.</summary>
        public Boolean          SSHAnyAddress             { get; set; }

        /// <summary>Keys to let in before the start: an account and a file with its public key(s).</summary>
        public List<(String Account, String File)>  AuthorizeSSHKeys  { get; } = [];

        #endregion

        #region Console

        /// <summary>From which level up the log is written to the console; null for none of it.</summary>
        public LogLevel?        ConsoleLogLevel           { get; set; } = LogLevel.Info;

        #endregion


        #region (static) DefaultFolder(Name)

        /// <summary>
        /// Where a folder is when no switch says: beside the project in a
        /// checkout of this repository, wherever the server is started from;
        /// and in the current directory anywhere else, which is the folder a
        /// published server is started in.
        /// </summary>
        /// <remarks>
        /// A checkout is recognised by the solution file at its root, looked
        /// for upwards from the binary and from the current directory. "dotnet
        /// run --project SMTPServerCLI" from the repository root and F5 in an
        /// IDE then use the same config/ - the one in git - rather than one each.
        /// </remarks>
        /// <param name="Name">The folder's name.</param>
        public static String DefaultFolder(String Name)
        {

            foreach (var start in new[] { AppContext.BaseDirectory, Environment.CurrentDirectory })
            {

                var directory = new DirectoryInfo(start);

                while (directory is not null)
                {

                    if (File.Exists(Path.Combine(directory.FullName, "SMTPServerCLI.slnx")))
                        return Path.Combine(directory.FullName, "SMTPServerCLI", Name);

                    directory = directory.Parent;

                }

            }

            return Path.Combine(Environment.CurrentDirectory, Name);

        }

        #endregion

    }

}
