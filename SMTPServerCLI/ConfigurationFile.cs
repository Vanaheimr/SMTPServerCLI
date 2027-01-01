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

using System.Text.Json;
using System.Text.Encodings.Web;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI
{

    /// <summary>
    /// smtpserver.json: the settings of one server, outside the source. What it
    /// says replaces the defaults of <see cref="Configuration"/>, and a switch
    /// replaces what it says.
    /// </summary>
    /// <remarks>
    /// <para>
    /// JSON with comments and trailing commas. Every key is optional; one that
    /// does not exist, or a value that makes no sense, is an error, not
    /// ignored: a misspelt "maxMesageSize" would otherwise be a limit
    /// somebody believes in and the server does not have.
    /// </para>
    /// <para>
    /// One table, <see cref="Entries"/>, says what there is: it reads the file,
    /// and <see cref="Write"/> - behind --write-config - writes one from it, so
    /// that neither knows a key the other does not.
    /// </para>
    /// <para>
    /// Not among them is <see cref="Configuration.RequireAuthForRelay"/>: a
    /// server without it is an open relay, and no line in a file should make one.
    /// </para>
    /// </remarks>
    public static class ConfigurationFile
    {

        #region Data

        /// <summary>
        /// The file looked for in the configuration folder when --config-file names no other.
        /// </summary>
        public const String FileName = "smtpserver.json";

        private static readonly JsonSerializerOptions asWritten = new() {
            // Read by people: "+" and "ü" as themselves. Nothing here ends up in HTML.
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        };

        #endregion

        #region (record) Entry

        /// <summary>
        /// One setting.
        /// </summary>
        /// <param name="Key">Its name in the file, "section.name" within a section.</param>
        /// <param name="Help">What it does.</param>
        /// <param name="Get">Its value, as it would be written.</param>
        /// <param name="Set">Takes a value from the file; what is wrong with it, or null.</param>
        /// <param name="IsSecret">Whether it is a password.</param>
        public sealed record Entry(String                                               Key,
                                   String                                               Help,
                                   Func<ServerSettings, Object?>                        Get,
                                   Func<ServerSettings, JsonElement, String, String?>   Set,
                                   Boolean                                              IsSecret = false);

        #endregion

        #region Entries

        private static readonly (String Name, String Text)[] sections = [
            ("listen",    "Where it listens."),
            ("tls",       "The certificate for STARTTLS and implicit TLS."),
            ("acme",      "A certificate from Let's Encrypt, instead: fetched, and renewed."),
            ("checks",    "What is checked of mail from other servers."),
            ("blocklists", "DNS blocklists: whether one names the address a mail comes from (RFC 5782)."),
            ("dkim",      "Signing of outgoing mail."),
            ("outbound",  "Mail to other servers."),
            ("reports",   "Reports to and from other servers, and receipts."),
            ("limits",    "How much one client, and all of them, may."),
            ("ssh",       "The command line over SSH.")
        ];

        /// <summary>
        /// Every setting there is, in the order they are written.
        /// </summary>
        public static IReadOnlyList<Entry> Entries { get; } = [

            Name   ("hostname",                         "The public hostname: banner, EHLO, Received headers.",
                    s => s.Hostname,                    (s, v) => s.Hostname = v),

            List   ("localDomains",                     "Domains whose mail is stored here; everything else is relayed, for accounts only. localhost always is.",
                    s => s.LocalDomains,                (s, v) => { s.LocalDomains = [.. v]; return null; }),

            Folder ("mailStore",                        "Received mail, the outbound queue, users.txt and aliases.txt.",
                    s => s.MailStoragePath,             (s, v) => s.MailStoragePath = v),

            new    ("logLevel",                         $"What is written to the console: one of {String.Join(", ", CLILogger.Levels)}.",
                    s => CLILogger.Name(s.ConsoleLogLevel),
                    (s, v, _) => {
                        if (v.ValueKind != JsonValueKind.String || !CLILogger.TryParse(v.GetString()!, out var level))
                            return $"wants one of {String.Join(", ", CLILogger.Levels)}";
                        s.ConsoleLogLevel = level;
                        return null;
                    }),


            Port   ("listen.port",                      "Mail from other servers. On the Internet: 25.",
                    s => s.Port,                        (s, v) => s.Port = v),

            Port   ("listen.submissionPort",            "Mail programs, STARTTLS and authentication. Usually 587.",
                    s => s.SubmissionPort,              (s, v) => s.SubmissionPort = v),

            Port   ("listen.implicitTlsPort",           "Mail programs, TLS from the first byte. Usually 465.",
                    s => s.ImplicitTlsPort,             (s, v) => s.ImplicitTlsPort = v),

            List   ("listen.addresses",                 "0.0.0.0 is every IPv4 address, :: every IPv6 one, 127.0.0.1 this host only.",
                    s => s.ListenAddresses.Select(address => address.ToString()),
                    (s, v) => {

                        var addresses = new List<System.Net.IPAddress>();

                        foreach (var text in v)
                            if ((text.Contains('.') || text.Contains(':')) && System.Net.IPAddress.TryParse(text, out var address))
                                addresses.Add(address);
                            else
                                return $"'{text}' is no IP address";

                        if (addresses.Count == 0)
                            return "names no address";

                        s.ListenAddresses = [.. addresses.Distinct()];
                        return null;

                    }),


            new    ("tls.certificate",                  "Certificate and key as PKCS#12. null: the self-signed one generated into the configuration folder.",
                    s => s.CertificatePath,
                    (s, v, folder) => {

                        if (v.ValueKind == JsonValueKind.Null)
                            s.CertificatePath = null;

                        else if (v.ValueKind != JsonValueKind.String || v.GetString() is not { Length: > 0 } path)
                            return "wants the name of a file, or null";

                        else if (!File.Exists(s.CertificatePath = Path.GetFullPath(path, folder)))
                            return $"there is no file '{s.CertificatePath}'";

                        return null;

                    }),

            Secret ("tls.certificatePassword",          "The password of that file.",
                    s => s.CertificatePassword,         (s, v) => s.CertificatePassword = v ?? ""),

            Flag   ("tls.requireStartTls",              "Refuse mail from other servers that do not encrypt. Some still do not.",
                    s => s.RequireStartTls,             (s, v) => s.RequireStartTls = v),


            Flag   ("acme.enabled",                     "Fetch one. The hostname has to lead here in the DNS, and port 80 has to be reachable from the Internet.",
                    s => s.AcmeEnabled,                 (s, v) => s.AcmeEnabled = v),

            Flag   ("acme.agreeToTerms",                "You agree to the terms of service of the certificate authority; it issues nothing otherwise. Let's Encrypt's: https://letsencrypt.org/repository/",
                    s => s.AcmeAgreeToTerms,            (s, v) => s.AcmeAgreeToTerms = v),

            new    ("acme.directory",                   $"The authority: {ACMEService.LetsEncrypt}, {ACMEService.LetsEncryptStaging} - try with this one first, its certificates are not trusted - or the URL of an ACME directory.",
                    s => s.AcmeDirectory,
                    (s, v, _) => {
                        if (v.ValueKind != JsonValueKind.String || ACMEService.DirectoryURL(v.GetString()!) is null)
                            return $"wants {ACMEService.LetsEncrypt}, {ACMEService.LetsEncryptStaging} or an https URL";
                        s.AcmeDirectory = v.GetString()!;
                        return null;
                    }),

            Mailbox("acme.contact",                     "An address for the authority to write to, if you like.",
                    s => s.AcmeContact,                 (s, v) => s.AcmeContact = v),

            List   ("acme.names",                       "The names the certificate is for. Empty: the hostname.",
                    s => s.AcmeNames,                   (s, v) => { s.AcmeNames = [.. v.Distinct()]; return null; }),

            Port   ("acme.port",                        "Where the authority's question is answered. It always comes to port 80: another one here needs a port-forward from there.",
                    s => s.AcmePort,                    (s, v) => s.AcmePort = v),


            Flag   ("checks.spf",                       "Whether the sending server may send for the domain (SPF).",
                    s => s.VerifySpf,                   (s, v) => s.VerifySpf = v),

            Flag   ("checks.dkim",                      "The signatures of the message (DKIM).",
                    s => s.VerifyDkim,                  (s, v) => s.VerifyDkim = v),

            Flag   ("checks.dmarc",                     "What the domain in From: asks for when neither holds (DMARC).",
                    s => s.VerifyDmarc,                 (s, v) => s.VerifyDmarc = v),

            Flag   ("checks.dmarcReject",               "Refuse what fails DMARC when its domain says p=reject, in place of marking it. Mail that came through a mailing list is lost by it; RFC 9989 is against it. Wants checks.dmarc.",
                    s => s.RejectOnDmarcPolicy,         (s, v) => s.RejectOnDmarcPolicy = v),


            List   ("blocklists.zones",                 "The lists asked about every client that is not signed in, e.g. zen.spamhaus.org. Mind their terms; many refuse what comes through a public name server.",
                    s => s.BlocklistZones,
                    (s, v) => {

                        if (v.FirstOrDefault(zone => !ServerSettings.IsBlocklistZone(zone)) is String wrong)
                            return $"wants the zones of DNS blocklists, like zen.spamhaus.org, which '{wrong}' is not";

                        s.BlocklistZones = [.. v.Distinct()];
                        return null;

                    }),

            new    ("blocklists.action",                "mark: take the mail of a client one of them names, and say so in it (X-DNSBL). reject: refuse it, but for the postmaster's.",
                    s => s.BlocklistAction.ToString().ToLowerInvariant(),
                    (s, v, _) => {

                        switch (v.ValueKind == JsonValueKind.String ? v.GetString() : null)
                        {
                            case "mark":    s.BlocklistAction = DnsBlocklistAction.Mark;    return null;
                            case "reject":  s.BlocklistAction = DnsBlocklistAction.Reject;  return null;
                            default:        return "wants mark or reject";
                        }

                    }),

            Number ("blocklists.timeoutSeconds",        "How long one is waited for. One that does not answer names nobody.",  1, 60,
                    s => (Int32) s.BlocklistTimeout.TotalSeconds,
                    (s, v) => s.BlocklistTimeout = TimeSpan.FromSeconds(v)),


            new    ("dkim.domain",                      "The d= domain. null: the first local domain other than localhost.",
                    s => s.DkimDomainAsSet,
                    (s, v, _) => {
                        if (v.ValueKind == JsonValueKind.Null)
                            s.DkimDomain = null;
                        else if (AsName(v) is String domain)
                            s.DkimDomain = domain;
                        else
                            return "wants a domain, or null";
                        return null;
                    }),

            new    ("dkim.selector",                    "The s= selector. A new one gets a new key pair, and needs a new record in the DNS.",
                    s => s.DkimSelector,
                    (s, v, _) => {
                        if (v.ValueKind != JsonValueKind.String || !ServerSettings.IsDkimSelector(v.GetString()!))
                            return "wants a selector: letters, digits, '-' and '.' only";
                        s.DkimSelector = v.GetString()!;
                        return null;
                    }),


            Flag   ("outbound.preferStartTls",          "Encrypt where the other server offers it.",
                    s => s.OutboundPreferStartTls,      (s, v) => s.OutboundPreferStartTls = v),

            Flag   ("outbound.requireStartTls",         "Deliver to nobody who does not.",
                    s => s.OutboundRequireStartTls,     (s, v) => s.OutboundRequireStartTls = v),

            Flag   ("outbound.dane",                    "Hold a server to the key its domain publishes in TLSA records (DANE, RFC 7672). Needs a name server that validates DNSSEC.",
                    s => s.EnableDane,                  (s, v) => s.EnableDane = v),

            Text   ("outbound.smarthost",               "Relay everything through this server. null: straight to each domain's MX.",
                    s => s.SmartHost,                   (s, v) => s.SmartHost = v),

            Port   ("outbound.smarthostPort",           "Its port.",
                    s => s.SmartHostPort,               (s, v) => s.SmartHostPort = v),

            Text   ("outbound.smarthostUser",           "The account to sign in with there, if any.",
                    s => s.SmartHostUsername,           (s, v) => s.SmartHostUsername = v),

            Secret ("outbound.smarthostPassword",       "And its password.",
                    s => s.SmartHostPassword,           (s, v) => s.SmartHostPassword = v),

            Number ("outbound.maxDeliveries",           "Deliveries at the same time.",                               1, 1000,
                    s => s.MaxConcurrentDeliveries,     (s, v) => s.MaxConcurrentDeliveries = v),

            Number ("outbound.maxDeliveriesPerDomain",  "Of those, to one domain.",                                   1, 1000,
                    s => s.MaxDeliveriesPerDomain,      (s, v) => s.MaxDeliveriesPerDomain = v),

            Flag   ("outbound.delayNotifications",      "Tell the sender when a message is still waiting after hours.",
                    s => s.SendDelayNotifications,      (s, v) => s.SendDelayNotifications = v),


            Flag   ("reports.dmarc",                    "Send domains that ask for it a daily summary of what came in their name.",
                    s => s.EnableDmarcReporting,        (s, v) => s.EnableDmarcReporting = v),

            Flag   ("reports.dmarcForensic",            "And a report of every single failure. These hold parts of the mail: think of its sender's privacy.",
                    s => s.EnableDmarcForensic,         (s, v) => s.EnableDmarcForensic = v),

            Mailbox("reports.dmarcAddress",             "Where they come from. null: dmarc-reports@<hostname>.",
                    s => s.DmarcReportEmail,            (s, v) => s.DmarcReportEmail = v),

            Text   ("reports.dmarcOrganization",        "Whose they are. null: the hostname.",
                    s => s.DmarcReportOrgName,          (s, v) => s.DmarcReportOrgName = v),

            Flag   ("reports.tls",                      "Send domains that ask for it a summary of how TLS to them went (RFC 8460).",
                    s => s.EnableTlsRptReporting,       (s, v) => s.EnableTlsRptReporting = v),

            Flag   ("reports.tlsIngestion",             "Read the TLS reports others send here.",
                    s => s.EnableTlsRptIngestion,       (s, v) => s.EnableTlsRptIngestion = v),

            Mailbox("reports.tlsAddress",               "Where ours come from. null: tls-reports@<hostname>.",
                    s => s.TlsRptReportEmail,           (s, v) => s.TlsRptReportEmail = v),

            Text   ("reports.tlsOrganization",          "Whose they are. null: the hostname.",
                    s => s.TlsRptReportOrgName,         (s, v) => s.TlsRptReportOrgName = v),

            Number ("reports.intervalHours",            "How often both are sent.",                                   1, 168,
                    s => (Int32) s.ReportingInterval.TotalHours,
                    (s, v) => s.ReportingInterval = TimeSpan.FromHours(v)),

            Flag   ("reports.readReceipts",             "Answer a request for a read receipt when a message is stored. It tells the sender that the address is read (RFC 8098 2.1).",
                    s => s.EnableAutoMdn,               (s, v) => s.EnableAutoMdn = v),


            // RFC 5321 4.5.3.1.7: a server must be able to receive messages of 64K octets.
            Number ("limits.maxMessageSize",            "Bytes in one message.",                                      64 * 1024, 1024 * 1024 * 1024,
                    s => s.MaxMessageSize,              (s, v) => s.MaxMessageSize = v),

            Number ("limits.maxRecipients",             "Recipients of one message. RFC 5321 wants 100 at least.",    1, 100_000,
                    s => s.MaxRecipients,               (s, v) => s.MaxRecipients = v),

            Number ("limits.maxConnections",            "Connections at the same time.",                              1, 100_000,
                    s => s.MaxTotalConnections,         (s, v) => s.MaxTotalConnections = v),

            Number ("limits.maxConnectionsPerAddress",  "Of those, from one address.",                                1, 100_000,
                    s => s.MaxConnectionsPerIp,         (s, v) => s.MaxConnectionsPerIp = v),

            Number ("limits.maxConnectionsPerAddressPerMinute",  "New ones from one address in a minute.",            1, 1_000_000,
                    s => s.MaxConnectionsPerIpPerMinute, (s, v) => s.MaxConnectionsPerIpPerMinute = v),

            Number ("limits.maxSignInsPerAddressPerHour",        "Attempts to sign in from one address in an hour.",  1, 1_000_000,
                    s => s.MaxAuthAttemptsPerIpPerHour, (s, v) => s.MaxAuthAttemptsPerIpPerHour = v),

            Number ("limits.maxMessagesPerAddressPerHour",       "Messages from one address in an hour.",             1, 1_000_000,
                    s => s.MaxMessagesPerIpPerHour,     (s, v) => s.MaxMessagesPerIpPerHour = v),

            Number ("limits.maxInvalidCommands",        "Senseless commands before the connection is closed.",        1, 1000,
                    s => s.MaxInvalidCommands,          (s, v) => s.MaxInvalidCommands = v),

            Number ("limits.signInFailureDelayMilliseconds",     "The wait after a wrong password.",                  0, 60_000,
                    s => s.AuthFailDelayMs,             (s, v) => s.AuthFailDelayMs = v),

            Number ("limits.sessionTimeoutSeconds",     "How long a client may say nothing. RFC 5321 wants 300 at least.",  10, 3600,
                    s => (Int32) s.SessionTimeout.TotalSeconds,
                    (s, v) => s.SessionTimeout = TimeSpan.FromSeconds(v)),


            Flag   ("ssh.enabled",                      "Serve it over SSH. Keys only, accounts of their own: --authorize-ssh-key.",
                    s => s.SSHEnabled,                  (s, v) => s.SSHEnabled = v),

            Port   ("ssh.port",                         "Its port.",
                    s => s.SSHPort,                     (s, v) => s.SSHPort = v),

            Flag   ("ssh.anyAddress",                   "On every address rather than the loopback only.",
                    s => s.SSHAnyAddress,               (s, v) => s.SSHAnyAddress = v)

        ];

        #endregion


        #region Load(Path, Settings)

        /// <summary>
        /// Read a file into the settings.
        /// </summary>
        /// <param name="Path">The file. Paths in it are relative to its folder.</param>
        /// <param name="Settings">What it changes.</param>
        /// <returns>Everything that is wrong with it; nothing when it was read.</returns>
        public static IReadOnlyList<String> Load(String          Path,
                                                 ServerSettings  Settings)
        {

            var file      = System.IO.Path.GetFullPath(Path);
            var problems  = new List<String>();

            JsonDocument document;

            try
            {
                document = JsonDocument.Parse(
                               ReadText(file),
                               new JsonDocumentOptions {
                                   CommentHandling           = JsonCommentHandling.Skip,
                                   AllowTrailingCommas       = true,
                                   AllowDuplicateProperties  = false
                               }
                           );
            }
            catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException)
            {
                return [ $"{file}: {e.Message}" ];
            }

            using (document)
            {

                if (document.RootElement.ValueKind != JsonValueKind.Object)
                    return [ $"{file}: this is no JSON object." ];

                Read(document.RootElement, "");

            }

            Settings.ConfigurationFilePath = file;

            return problems;


            void Read(JsonElement Object, String Section)
            {
                foreach (var property in Object.EnumerateObject())
                {

                    var key = Section + property.Name;

                    if (Entries.FirstOrDefault(entry => entry.Key == key) is Entry entry)
                    {

                        if (entry.Set(Settings, property.Value, System.IO.Path.GetDirectoryName(file)!) is String problem)
                            problems.Add($"{file}: \"{key}\" {problem}.");

                        else if (entry.IsSecret && property.Value.ValueKind == JsonValueKind.String)
                            Settings.ConfigurationFileHasSecrets = true;

                    }

                    else if (Section.Length == 0 && sections.Any(section => section.Name == property.Name))
                    {

                        if (property.Value.ValueKind == JsonValueKind.Object)
                            Read(property.Value, $"{property.Name}.");
                        else
                            problems.Add($"{file}: \"{key}\" wants an object, {{ ... }}.");

                    }

                    else
                        problems.Add($"{file}: there is no setting \"{key}\". " +
                                     (Section.Length > 0
                                          ? $"In \"{Section[..^1]}\" there are {String.Join(", ", Entries.Where(entry => entry.Key.StartsWith(Section)).Select(entry => entry.Key[Section.Length..]))}."
                                          : $"There are {String.Join(", ", Entries.Select(entry => entry.Key.Split('.')[0]).Distinct())}."));

                }
            }

        }

        #endregion

        #region ReadText(Path)

        /// <summary>
        /// The text of a file, also while somebody has it open to write.
        /// </summary>
        internal static String ReadText(String Path)
        {

            using var reader = new StreamReader(new FileStream(Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));

            return reader.ReadToEnd();

        }

        #endregion

        #region Write(Settings)

        /// <summary>
        /// A file that says what the settings say: every setting with what it
        /// does, those still at their default commented out - so that a default
        /// that changes one day is not held on to by accident.
        /// </summary>
        /// <param name="Settings">The settings.</param>
        public static IEnumerable<String> Write(ServerSettings Settings)
        {

            var defaults = new ServerSettings();

            yield return $"// {FileName} - the settings of SMTPServerCLI. Read at the start from the";
            yield return  "// configuration folder, or from where --config-file says; a switch replaces";
            yield return  "// what is said here.";
            yield return  "// What is commented out is at its default. Paths are relative to this file.";
            yield return  "{";

            var section = "";

            foreach (var entry in Entries)
            {

                var dot   = entry.Key.IndexOf('.');
                var name  = entry.Key[(dot + 1)..];
                var its   = dot < 0 ? "" : entry.Key[..dot];

                if (its != section)
                {

                    if (section.Length > 0)
                        yield return "  },";

                    yield return "";
                    yield return $"  // {sections.First(candidate => candidate.Name == its).Text}";
                    yield return $"  \"{its}\": {{";

                    section = its;

                }

                var indent  = section.Length > 0 ? "    " : "  ";
                var value   = JsonSerializer.Serialize(entry.Get(Settings), asWritten);

                yield return "";

                foreach (var line in Usage.Wrap(entry.Help, $"{indent}// ", $"{indent}// "))
                    yield return line;

                yield return $"{indent}{(value == JsonSerializer.Serialize(entry.Get(defaults), asWritten) ? "// " : "")}\"{name}\": {value},";

            }

            yield return "  }";
            yield return "}";

        }

        #endregion


        #region (private static) The kinds of entries

        private static String? AsName(JsonElement Value)

            => Value.ValueKind == JsonValueKind.String &&
               Value.GetString()!.Trim().TrimEnd('.').ToLowerInvariant() is { Length: > 0 } name &&
               !name.Any(Char.IsWhiteSpace)
                   ? name
                   : null;

        private static Entry Name(String Key, String Help, Func<ServerSettings, String> Get, Action<ServerSettings, String> Set)

            => new (Key, Help, Get, (settings, value, _) => {

                   if (AsName(value) is not String name)
                       return "wants a name";

                   Set(settings, name);
                   return null;

               });

        private static Entry Folder(String Key, String Help, Func<ServerSettings, String> Get, Action<ServerSettings, String> Set)

            => new (Key, Help, Get, (settings, value, folder) => {

                   if (value.ValueKind != JsonValueKind.String || value.GetString() is not { Length: > 0 } path)
                       return "wants a directory";

                   Set(settings, Path.GetFullPath(path, folder));
                   return null;

               });

        private static Entry Text(String Key, String Help, Func<ServerSettings, String?> Get, Action<ServerSettings, String?> Set)

            => new (Key, Help, Get, (settings, value, _) => {

                   if (value.ValueKind != JsonValueKind.Null &&
                      (value.ValueKind != JsonValueKind.String || value.GetString()!.Length == 0))
                       return "wants a text, or null";

                   Set(settings, value.GetString());
                   return null;

               });

        private static Entry Secret(String Key, String Help, Func<ServerSettings, String?> Get, Action<ServerSettings, String?> Set)

            => new (Key, Help, Get, (settings, value, _) => {

                   // Empty is a password as well: a PKCS#12 file may have none.
                   if (value.ValueKind is not (JsonValueKind.String or JsonValueKind.Null))
                       return "wants a text, or null";

                   Set(settings, value.GetString());
                   return null;

               }, IsSecret: true);

        private static Entry Mailbox(String Key, String Help, Func<ServerSettings, String?> Get, Action<ServerSettings, String?> Set)

            => new (Key, Help, Get, (settings, value, _) => {

                   if (value.ValueKind != JsonValueKind.Null &&
                      (value.ValueKind != JsonValueKind.String || !SmtpPath.IsMailbox(value.GetString()!)))
                       return "wants an address, name@domain, or null";

                   Set(settings, value.GetString());
                   return null;

               });

        private static Entry List(String Key, String Help, Func<ServerSettings, IEnumerable<String>> Get, Func<ServerSettings, String[], String?> Set)

            => new (Key, Help, Get, (settings, value, _) =>

                   value.ValueKind != JsonValueKind.Array || value.EnumerateArray().Any(item => AsName(item) is null)
                       ? "wants a list of names, [ \"...\", \"...\" ]"
                       : Set(settings, [.. value.EnumerateArray().Select(item => AsName(item)!)]));

        private static Entry Flag(String Key, String Help, Func<ServerSettings, Boolean> Get, Action<ServerSettings, Boolean> Set)

            => new (Key, Help, settings => Get(settings), (settings, value, _) => {

                   if (value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                       return "wants true or false";

                   Set(settings, value.GetBoolean());
                   return null;

               });

        private static Entry Number(String Key, String Help, Int32 Min, Int32 Max, Func<ServerSettings, Int32> Get, Action<ServerSettings, Int32> Set)

            => new (Key, Help, settings => Get(settings), (settings, value, _) => {

                   if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt32(out var number) || number < Min || number > Max)
                       return $"wants a number from {Min} to {Max}";

                   Set(settings, number);
                   return null;

               });

        private static Entry Port(String Key, String Help, Func<ServerSettings, UInt16> Get, Action<ServerSettings, UInt16> Set)

            => Number(Key, Help, 1, UInt16.MaxValue, settings => Get(settings), (settings, value) => Set(settings, (UInt16) value));

        #endregion

    }

}
