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

using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI.Systemd;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI
{

    /// <summary>
    /// One running SMTP server: the listeners, the outbound queue and what
    /// drains it, DKIM signing, the optional reporting - and the files all of
    /// that lives in.
    /// </summary>
    /// <remarks>
    /// Everything the command line can be asked about is reachable from here,
    /// so that a command is a way of looking at this and never a second
    /// implementation of it.
    /// </remarks>
    public sealed class SMTPServerInstance : IAsyncDisposable
    {

        #region Data

        /// <summary>
        /// The account the first start makes up, where there are none.
        /// </summary>
        public const String FirstAccountName = "admin";

        private readonly  CancellationTokenSource  stopping  = new();
        private           SMTPServer?              server;
        private           Task?                    serverTask;
        private           X509Certificate2?        ownCertificate;

        #endregion

        #region Properties

        /// <summary>What this start runs with.</summary>
        public ServerSettings          Settings                 { get; }

        /// <summary>The log on the console.</summary>
        public CLILogger               Logger                   { get; }

        /// <summary>The name servers SPF, DKIM, DMARC, MX and DANE are asked through.</summary>
        public DNSClient               DNSClient                { get; } = new();

        /// <summary>The accounts the server authenticates.</summary>
        public UsersFile               Users                    { get; }

        /// <summary>The addresses they have beside their own name's.</summary>
        public AliasesFile             Aliases                  { get; }

        /// <summary>Whose an address is.</summary>
        public AccountAddresses        Addresses                { get; }

        /// <summary>The outbound queue.</summary>
        public FileMailQueue           MailQueue                { get; private set; } = null!;

        /// <summary>What drains the outbound queue.</summary>
        public QueueProcessor          QueueProcessor           { get; private set; } = null!;

        /// <summary>How the command line sends mail: through the queue, DKIM-signed on its way out.</summary>
        public MailSender              MailSender               { get; private set; } = null!;

        /// <summary>Outbound TLS reporting (RFC 8460), where it is switched on.</summary>
        public TlsRptReportService?    TlsRptService            { get; private set; }

        /// <summary>The server's certificate file, generated or given.</summary>
        public String                  CertificatePath          { get; private set; } = "";

        /// <summary>The server's certificate, for the banner and status.</summary>
        public X509Certificate2?       Certificate
            => ACME?.Current?.Certificate ?? ownCertificate;

        /// <summary>Whether the certificate is self-signed - generated on a first start, most likely.</summary>
        public Boolean                 CertificateSelfSigned
            => Certificate is X509Certificate2 certificate && certificate.Subject == certificate.Issuer;

        /// <summary>What fetches the certificate from Let's Encrypt; null where nothing does.</summary>
        public ACMEService?            ACME                     { get; private set; }

        /// <summary>How long it waits between two looks at an order: the tests' authority is quicker than most.</summary>
        internal TimeSpan?             AcmePollInterval         { get; set; }

        /// <summary>The private DKIM key.</summary>
        public String                  DkimPrivateKeyPath
            => Path.Combine(Settings.ConfigDirectory, $"dkim_{Settings.DkimSelector}.private.pem");

        /// <summary>The password made up at the first start, to be shown once; null on any other.</summary>
        public String?                 FirstAccountPassword     { get; private set; }

        /// <summary>
        /// Under systemd, the file the first start wrote that password to - in
        /// place of the banner, which goes into the journal; null elsewhere.
        /// </summary>
        public String?                 FirstStartFile           { get; private set; }

        /// <summary>
        /// Under systemd, why that file could not be written - the password is
        /// then shown nowhere; null where it was, or where it was not needed.
        /// </summary>
        public String?                 FirstStartFileProblem    { get; private set; }

        /// <summary>What the first start had to generate, line by line, for the banner.</summary>
        public List<String>            Generated                { get; } = [];

        /// <summary>The ports systemd bound and handed over, rather than the server.</summary>
        public HashSet<UInt16>         HandedOverPorts          { get; } = [];

        /// <summary>When the server started answering.</summary>
        public DateTimeOffset          StartedAt                { get; private set; }

        /// <summary>The command line over SSH, where it is served.</summary>
        public SSHService?             SSH                      { get; private set; }

        /// <summary>Whether its listeners are still accepting.</summary>
        public Boolean                 IsRunning
            => serverTask is { IsCompleted: false };

        #endregion

        #region Constructor(s)

        /// <summary>
        /// A server with the given settings, not yet started.
        /// </summary>
        /// <param name="Settings">What it runs with.</param>
        /// <param name="Logger">Its log.</param>
        public SMTPServerInstance(ServerSettings  Settings,
                                  CLILogger       Logger)
        {

            this.Settings  = Settings;
            this.Logger    = Logger;
            this.Users     = new UsersFile  (Settings.UsersFilePath);
            this.Aliases   = new AliasesFile(Settings.AliasesFilePath);
            this.Addresses = new AccountAddresses(Settings, Users, Aliases);

        }

        #endregion


        #region Start()

        /// <summary>
        /// Generate what a first start needs, build the server and its queue,
        /// and bind the listeners. Throws where a port cannot be bound or a file
        /// cannot be read - the server is then not running.
        /// </summary>
        public async Task Start()
        {

            PrivateFiles.CreateDirectory(Settings.ConfigDirectory);
            PrivateFiles.CreateDirectory(Settings.MailStoragePath);

            // The machine's name servers, read from its network configuration -
            // which a process may be forbidden to read: under a unit whose
            // RestrictAddressFamilies= leaves out AF_NETLINK, .NET cannot list
            // the network interfaces. The server starts all the same, but MX,
            // SPF, DKIM, DMARC and DANE ask nobody, and every delivery waits.
            if (DNSClient.DNSServers.Count == 0)
                Logger.Log(LogLevel.Warning, "This server knows no name servers: the network configuration named none, or could not be read " +
                                             "(under systemd: does RestrictAddressFamilies= allow AF_NETLINK?). MX, SPF, DKIM and DMARC " +
                                             "cannot be looked up, and mail to other servers stays in the queue.");

            #region TLS certificate - the one given, or a self-signed one generated on the first start

            if (Settings.CertificatePath is String given)
                CertificatePath = Path.GetFullPath(given);

            else
            {

                CertificatePath = Path.Combine(Settings.ConfigDirectory, "server.pfx");

                if (!File.Exists(CertificatePath))
                {
                    GenerateSelfSignedCertificate(CertificatePath, Settings.CertificatePassword, Settings.Hostname);
                    Generated.Add($"a self-signed TLS certificate for '{Settings.Hostname}': {CertificatePath}");
                }

            }

            ownCertificate = X509CertificateLoader.LoadPkcs12FromFile(CertificatePath, Settings.CertificatePassword);

            // The one above is what is presented until the first certificate comes.
            if (Settings.AcmeEnabled)
            {

                if (ACMEService.WhyNot(Settings) is String whyNot)
                    throw new InvalidOperationException(whyNot);

                ACME = new ACMEService(Settings, DNSClient, Logger, AcmePollInterval);

            }

            var ownChain = new ServerCertificateChain(ownCertificate);

            #endregion

            #region DKIM key pair - generated on the first start

            if (!File.Exists(DkimPrivateKeyPath))
            {
                DkimKeyGenerator.SaveKeyPair(Settings.ConfigDirectory, Settings.DkimDomain, Settings.DkimSelector);
                Generated.Add($"a DKIM key pair for selector '{Settings.DkimSelector}': {DkimPrivateKeyPath}");
            }

            var dkimSigner = new DkimSigner(new DkimConfig {
                                 Domain         = Settings.DkimDomain,
                                 Selector       = Settings.DkimSelector,
                                 PrivateKeyPem  = await File.ReadAllTextAsync(DkimPrivateKeyPath)
                             }, Logger);

            #endregion

            #region Accounts - one with a made-up password, rather than none

            // Before the server is made: Hermod writes a users.txt without
            // accounts where it finds none - a server nobody can submit to -
            // and leaves one it finds alone.
            if (Users.CreateWithFirstAccount(FirstAccountName, out var password) && password is not null)
            {

                FirstAccountPassword = password;

                // Under systemd the banner goes into the journal, readable by
                // the groups adm and systemd-journal, and kept for months: the
                // password goes into a file of the service's own instead.
                var service = Settings.Service ?? SystemdService.Current;

                if (service.IsService)
                {

                    var directory = service.StateDirectory ?? Settings.ConfigDirectory;

                    try
                    {
                        FirstStartFile = Systemd.FirstStartFile.Write(directory,
                                                                      FirstAccountName,
                                                                      password,
                                                                      Settings.SSHEnabled ? Settings.SSHPort : null);
                    }
                    catch (Exception e)
                    {
                        FirstStartFileProblem = $"{Path.Combine(directory, Systemd.FirstStartFile.Name)}: {e.Message}";
                    }

                }

            }

            #endregion

            #region Files another start, or an older version, left open to everybody on the machine

            // Those this server made itself are closed. A certificate given with
            // --certificate is somebody else's, and so is the mode of a folder
            // that was there before: of the mail in it, this only warns.
            foreach (var secret in new[] { Settings.CertificatePath is null ? CertificatePath : null,
                                           DkimPrivateKeyPath,
                                           Settings.UsersFilePath })
                if (secret is not null && PrivateFiles.Close(secret))
                    Logger.Log(LogLevel.Info, $"{secret} could be read by other users of this machine; it is 0600 now.");

            if (PrivateFiles.IsOpenToOthers(Settings.MailStoragePath))
                Logger.Log(LogLevel.Warning, $"Other users of this machine can look into {Settings.MailStoragePath}, " +
                                             $"and read mail stored there before: chmod 700 {Settings.MailStoragePath}");

            // systemd's own copy of a credential is the service's alone, whatever its mode says.
            if (Settings is { ConfigurationFilePath: String configurationFile, ConfigurationFileHasSecrets: true } &&
                PrivateFiles.IsOpenToOthers(configurationFile) &&
                !(Environment.GetEnvironmentVariable("CREDENTIALS_DIRECTORY") is { Length: > 0 } credentials && configurationFile.StartsWith(credentials)))
                Logger.Log(LogLevel.Warning, $"There is a password in {configurationFile}, and other users of this machine can read it: chmod 600 {configurationFile}");

            #endregion

            #region Sockets systemd handed over - in place of the ports they are bound to

            var handedOver        = Settings.HandedOverSockets ?? SystemdSockets.Current;

            foreach (var problem in handedOver.Problems)
                Logger.Log(LogLevel.Warning, problem);

            var mtaSockets        = handedOver.For(Settings.Port);
            var submissionSockets = handedOver.For(Settings.SubmissionPort);
            var implicitTlsSockets= handedOver.For(Settings.ImplicitTlsPort);

            foreach (var (port, sockets) in new[] { (Settings.Port,            mtaSockets),
                                                    (Settings.SubmissionPort,  submissionSockets),
                                                    (Settings.ImplicitTlsPort, implicitTlsSockets) })
                if (sockets.Count > 0)
                {
                    HandedOverPorts.Add(port);
                    Logger.Log(LogLevel.Info, $"Port {port}: accepting on the socket(s) systemd handed over - " +
                                              String.Join(", ", handedOver.All.Where(socket => sockets.Contains(socket.Socket))));
                }

            foreach (var untaken in handedOver.Untaken)
                Logger.Log(LogLevel.Warning, $"systemd handed over {untaken}, which is on no port of this server - " +
                                             "was the .socket unit written for other switches than the service's?");

            #endregion

            #region Server configuration

            var smtpServerConfig = new SMTPServerConfig {

                Hostname                 = Settings.Hostname,
                ListenAddresses          = Settings.ListenAddresses,
                InheritedMtaSockets          = mtaSockets,
                InheritedSubmissionSockets   = submissionSockets,
                InheritedImplicitTlsSockets  = implicitTlsSockets,
                Port                     = IPPort.Parse(Settings.Port),
                SubmissionPort           = IPPort.Parse(Settings.SubmissionPort),
                ImplicitTlsPort          = IPPort.Parse(Settings.ImplicitTlsPort),
                MailStoragePath          = Settings.MailStoragePath,
                CertificatePath          = CertificatePath,
                CertificatePassword      = Settings.CertificatePassword,
                ServerCertificateSelector  = ACME is ACMEService acme
                                                 ? _ => acme.Current ?? ownChain
                                                 : null,
                RequireStartTls          = Settings.RequireStartTls,
                VerifyDkim               = Settings.VerifyDkim,
                VerifySpf                = Settings.VerifySpf,
                VerifyDmarc              = Settings.VerifyDmarc,
                RejectOnDmarcPolicy      = Settings.RejectOnDmarcPolicy
                                               ? static (verification, client) => true
                                               : null,
                DnsBlocklists            = Settings.BlocklistZones.Count > 0
                                               ? new DnsBlocklistConfig {
                                                     Zones                  = Settings.BlocklistZones,
                                                     Action                 = Settings.BlocklistAction,
                                                     Timeout                = Settings.BlocklistTimeout,
                                                     CheckPrivateAddresses  = Settings.BlocklistPrivateAddresses
                                                 }
                                               : null,
                MaxMessageSize           = Settings.MaxMessageSize,
                MaxRecipients            = Settings.MaxRecipients,
                SessionTimeout           = Settings.SessionTimeout,

                // Mail to local domains is stored locally; anything else is relay and requires authentication.
                LocalDomains             = LocalDomains(Settings.LocalDomains),
                RequireAuthForRelay      = Configuration.RequireAuthForRelay,
                RequireAuthOnSubmission  = Configuration.RequireAuthOnSubmission,

                EnableDmarcReporting     = Settings.EnableDmarcReporting,
                EnableDmarcForensic      = Settings.EnableDmarcForensic,
                DmarcReportEmail         = Settings.DmarcReportAddress,
                DmarcReportOrgName       = Settings.DmarcReportOrgName ?? Settings.Hostname,
                DmarcReportInterval      = Settings.ReportingInterval,

                EnableTlsRptIngestion    = Settings.EnableTlsRptIngestion,
                EnableAutoMdn            = Settings.EnableAutoMdn

            };

            var rateLimitConfig = new RateLimitConfig {
                MaxTotalConnections           = Settings.MaxTotalConnections,
                MaxConnectionsPerIp           = Settings.MaxConnectionsPerIp,
                MaxConnectionsPerIpPerMinute  = Settings.MaxConnectionsPerIpPerMinute,
                MaxAuthAttemptsPerIpPerHour   = Settings.MaxAuthAttemptsPerIpPerHour,
                MaxMessagesPerIpPerHour       = Settings.MaxMessagesPerIpPerHour,
                MaxInvalidCommands            = Settings.MaxInvalidCommands,
                AuthFailDelayMs               = Settings.AuthFailDelayMs
            };

            #endregion

            #region Outbound queue, relay client and reporting

            MailQueue = new FileMailQueue(Settings.MailStoragePath, Logger);

            var outboundConfig = new SmtpOutboundConfig {
                LocalHostname      = Settings.Hostname,
                PreferStartTls     = Settings.OutboundPreferStartTls,
                RequireStartTls    = Settings.OutboundRequireStartTls,
                EnableDane         = Settings.EnableDane,
                SmartHost          = Settings.SmartHost,
                SmartHostPort      = IPPort.Parse(Settings.SmartHostPort),
                SmartHostUsername  = Settings.SmartHostUsername,
                SmartHostPassword  = Settings.SmartHostPassword
            };

            // TLS-RPT (RFC 8460) outbound reporting.
            if (Settings.EnableTlsRptReporting)
            {

                var tlsRptEmail   = Settings.TlsRptReportAddress;
                var tlsRptOptions = new TlsRptReportingOptions(
                                        OrgName:            Settings.TlsRptReportOrgName ?? Settings.Hostname,
                                        ReportFromDisplay:  $"TLS Reports <{tlsRptEmail}>",
                                        ReportFromAddress:  tlsRptEmail,
                                        ReportingDomain:    Settings.Hostname,
                                        ContactInfo:        $"postmaster@{Settings.Hostname}",
                                        Interval:           Settings.ReportingInterval
                                    );

                TlsRptService = new TlsRptReportService(
                                    new TlsRptAggregator(Path.Combine(Settings.MailStoragePath, "tlsrpt-state.json"), Logger),
                                    new TlsRptResolver(DNSClient, Logger),
                                    MailQueue,
                                    tlsRptOptions,
                                    Logger
                                );

            }

            var outboundClient  = new SMTPOutboundClient(outboundConfig, dkimSigner, DNSClient, Logger,
                                                         TlsRptService is not null ? TlsRptService.Record : null);

            QueueProcessor      = new QueueProcessor(
                                      MailQueue,
                                      outboundClient,
                                      new BounceHandler(smtpServerConfig, MailQueue, Logger),
                                      new QueueProcessorConfig {
                                          MaxConcurrentDeliveries  = (UInt32) Settings.MaxConcurrentDeliveries,
                                          MaxDeliveriesPerDomain   = (UInt32) Settings.MaxDeliveriesPerDomain,
                                          SendDelayNotifications   = Settings.SendDelayNotifications
                                      },
                                      Logger
                                  );

            MailSender          = new MailSender(MailQueue, Logger, outboundClient);

            #endregion

            #region Start-up

            server = new SMTPServer(
                         smtpServerConfig,
                         DNSClient,
                         logger:           Logger,
                         userStore:        new PinnedCertificateUserStore(Users),
                         mailQueue:        MailQueue,
                         rateLimitConfig:  rateLimitConfig,
                         // Mail for an address at a local domain that is nobody's is refused.
                         recipientValidator:  Addresses,
                         // And whoever signed in sends as their own addresses alone.
                         senderValidator:     Addresses
                     );

            // A bounce, a DSN or a report for one of this server's own
            // domains - to its own postmaster, say - goes into its own mail
            // store, not out to a smarthost or to an MX that is this server.
            QueueProcessor.LocalDelivery = server.LocalDelivery;

            await QueueProcessor.StartAsync(stopping.Token);

            if (TlsRptService is not null)
                _ = TlsRptService.RunAsync(stopping.Token);

            // Everything up to the listeners is bound before Start first
            // awaits, so a port somebody else has is a faulted task by now -
            // and a server that did not start says so here rather than later.
            serverTask = server.Start(stopping.Token);

            if (serverTask.IsFaulted)
                await serverTask;

            // After the mail ports: a certificate is asked for once there is somebody to present it.
            if (ACME is not null)
                await ACME.Start();

            StartedAt = Timestamp.Now;

            #endregion

            #region The command line over SSH

            if (Settings.SSHEnabled)
            {

                SSH = new SSHService(this);

                foreach (var (account, file) in Settings.AuthorizeSSHKeys)
                {

                    if (!File.Exists(file))
                        throw new InvalidOperationException($"--authorize-ssh-key: there is no file '{file}'.");

                    if (!SSH.Accounts.TryAuthorize(account, await File.ReadAllTextAsync(file), out var added, out var refused))
                        throw new InvalidOperationException($"--authorize-ssh-key: '{file}' - {refused}");

                    foreach (var fingerprint in added)
                        Logger.Log(LogLevel.Info, $"'{account}' may sign in to the command line over SSH with the key {fingerprint} now.");

                }

                await SSH.Start();

            }

            #endregion

            #region Ready - for systemd, with Type=notify

            // The ports are bound, the queue runs: what comes after this
            // service, and "systemctl start", may go on now.
            (Settings.Service ?? SystemdService.Current).Notify("READY=1", $"STATUS=Accepting mail on port {Settings.Port}");

            #endregion

        }

        #endregion

        #region MtaEndPoints / SubmissionEndPoints

        /// <summary>Where the MTA port is bound, once started - with the port the system chose for a 0.</summary>
        public IReadOnlyList<System.Net.IPEndPoint> MtaEndPoints
            => server?.MtaEndPoints ?? [];

        /// <summary>Where the submission port is bound, once started.</summary>
        public IReadOnlyList<System.Net.IPEndPoint> SubmissionEndPoints
            => server?.SubmissionEndPoints ?? [];

        #endregion

        #region Listeners

        /// <summary>
        /// Where the server answers, and what: the MTA port, the submission
        /// port and - with a certificate - the implicit-TLS port.
        /// </summary>
        public IEnumerable<(String Label, String Value)> Listeners()
        {

            yield return ("SMTP (MTA)",    $"{Where(server?.MtaEndPoints, Settings.Port)}{FromSystemd(Settings.Port)} - mail from other servers" +
                                           (Settings.RequireStartTls ? ", STARTTLS required" : ", STARTTLS offered"));

            yield return ("submission",    $"{Where(server?.SubmissionEndPoints, Settings.SubmissionPort)}{FromSystemd(Settings.SubmissionPort)} - clients, STARTTLS, " +
                                           (Configuration.RequireAuthOnSubmission ? "authentication required" : "authentication optional"));

            yield return ("SMTPS",         Certificate is not null
                                               ? $"{Where(server?.ImplicitTlsEndPoints, Settings.ImplicitTlsPort)}{FromSystemd(Settings.ImplicitTlsPort)} - clients, TLS from the first byte"
                                               : "off - no certificate");

            // Where the ports are bound - systemd's addresses for its sockets,
            // which need not be the ones --listen said.
            var bound = (server?.MtaEndPoints ?? []).Concat(server?.SubmissionEndPoints ?? []).Concat(server?.ImplicitTlsEndPoints ?? []).
                            Select(endPoint => endPoint.Address).
                            Distinct().
                            ToArray();

            yield return ("addresses",     String.Join(", ", (bound.Length > 0 ? bound : [.. Settings.ListenAddresses]).Select(Describe)));

        }

        private String FromSystemd(UInt16 Port)

            => HandedOverPorts.Contains(Port)
                   ? ", handed over by systemd"
                   : "";

        /// <summary>
        /// "port 2525", from the end points actually bound where there are any -
        /// so a port 0 reads as the one the system chose.
        /// </summary>
        private static String Where(IReadOnlyList<System.Net.IPEndPoint>? EndPoints, UInt16 Port)
        {

            var ports = EndPoints is { Count: > 0 }
                            ? EndPoints.Select(endPoint => endPoint.Port).Distinct().ToArray()
                            : [ Port ];

            return $"port {String.Join(", ", ports)}";

        }

        /// <summary>
        /// An address to listen on, as said to a person: the wildcards by what
        /// they mean.
        /// </summary>
        public static String Describe(System.Net.IPAddress Address)
        {

            if (Address.Equals(System.Net.IPAddress.Any))
                return "0.0.0.0 (every IPv4 address)";

            if (Address.Equals(System.Net.IPAddress.IPv6Any))
                return ":: (every IPv6 address)";

            if (System.Net.IPAddress.IsLoopback(Address))
                return $"{Address} (this host only)";

            return Address.ToString();

        }

        #endregion

        #region BuiltFrom()

        /// <summary>
        /// What this was built from: each repository's assembly with the commit
        /// its build stamped into it - see Directory.Build.props.
        /// </summary>
        public static IEnumerable<String> BuiltFrom()
        {

            foreach (var assembly in new[] { typeof(Program).Assembly,
                                             typeof(SMTPServer).Assembly,
                                             typeof(org.GraphDefined.Vanaheimr.CLI.ICLI).Assembly })
            {

                var metadata    = assembly.GetCustomAttributes<AssemblyMetadataAttribute>().ToArray();
                var repository  = metadata.FirstOrDefault(entry => entry.Key == "GitRepository")?.Value ?? assembly.GetName().Name;
                var commit      = metadata.FirstOrDefault(entry => entry.Key == "GitCommit")?.    Value ?? "unknown";

                yield return $"{repository,-15}{commit}";

            }

        }

        #endregion


        #region (static) LocalDomains(Domains)

        /// <summary>
        /// The local domains as the server compares them, with localhost always among them.
        /// </summary>
        public static HashSet<String> LocalDomains(IEnumerable<String> Domains)
        {

            var result = Domains.Select (domain => domain.Trim().TrimEnd('.').ToLowerInvariant()).
                                 Where  (domain => !String.IsNullOrEmpty(domain)).
                                 ToHashSet();

            // Always deliver localhost mail locally.
            result.Add("localhost");
            result.Add("localhost.localdomain");

            return result;

        }

        #endregion

        #region (private static) GenerateSelfSignedCertificate(Path, Password, Hostname)

        private static void GenerateSelfSignedCertificate(String Path, String Password, String Hostname)
        {

            using var rsa = RSA.Create(4096);

            var request = new CertificateRequest(
                              $"CN={Hostname}",
                              rsa,
                              HashAlgorithmName.SHA256,
                              RSASignaturePadding.Pkcs1
                          );

            request.CertificateExtensions.Add(
                new X509BasicConstraintsExtension(false, false, 0, false)
            );

            request.CertificateExtensions.Add(
                new X509KeyUsageExtension(
                    X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
                    false
                )
            );

            request.CertificateExtensions.Add(
                new X509EnhancedKeyUsageExtension(
                    [new("1.3.6.1.5.5.7.3.1")],   // Server Authentication
                    critical: false
                )
            );

            var sanBuilder = new SubjectAlternativeNameBuilder();
            sanBuilder.AddDnsName(Hostname);
            sanBuilder.AddDnsName("localhost");
            sanBuilder.AddIpAddress(System.Net.IPAddress.Loopback);
            sanBuilder.AddIpAddress(System.Net.IPAddress.IPv6Loopback);
            request.CertificateExtensions.Add(sanBuilder.Build());

            using var cert = request.CreateSelfSigned(
                                 DateTimeOffset.UtcNow.AddDays(-1),
                                 DateTimeOffset.UtcNow.AddYears(1)
                             );

            // The password is in the source: what protects the key is who may read the file.
            using var file = PrivateFiles.Create(Path);
            file.Write(cert.Export(X509ContentType.Pfx, Password));

        }

        #endregion


        #region DisposeAsync()

        /// <summary>
        /// Stop accepting, let the sessions that are running finish, stop the
        /// queue - what is in it stays on disk for the next start - and let go
        /// of the files.
        /// </summary>
        public async ValueTask DisposeAsync()
        {

            // systemd waits for the stop, rather than taking this for a crash.
            (Settings.Service ?? SystemdService.Current).Notify("STOPPING=1");

            await stopping.CancelAsync();

            // The sessions over SSH first, while the server they speak about is still there to say goodbye.
            if (SSH is not null)
                await SSH.DisposeAsync();

            if (server is not null)
                await server.DisposeAsync();

            if (ACME is not null)
                await ACME.DisposeAsync();

            if (QueueProcessor is not null)
                await QueueProcessor.DisposeAsync();

            MailQueue?.Dispose();
            ownCertificate?.Dispose();
            stopping.Dispose();

        }

        #endregion

    }

}
