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

using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod.ACME;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI
{

    /// <summary>
    /// The server's certificate from Let's Encrypt, or another certificate
    /// authority that speaks ACME (RFC 8555): fetched, kept, and renewed while
    /// the server runs.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The authority asks the name itself whether this server holds it, by HTTP
    /// on port 80 (http-01): a small web server answers there, and nothing but
    /// that. Hermod does the rest, renewal at the time the authority suggests
    /// included; a new certificate is presented from the next handshake on.
    /// </para>
    /// <para>
    /// Mail does not wait for any of it. Until the first certificate is there -
    /// the DNS not set up yet, the authority not reachable - the server presents
    /// its own self-signed one, which other mail servers take, and this tries
    /// again.
    /// </para>
    /// <para>
    /// Each authority has a folder of its own in config/acme, with the key of
    /// the account and the certificate: one from the staging environment, tried
    /// first, is not taken for a real one afterwards.
    /// </para>
    /// </remarks>
    public sealed class ACMEService : IAsyncDisposable
    {

        #region Data

        /// <summary>The names --acme-directory knows, for the URLs of Let's Encrypt.</summary>
        public const String LetsEncrypt         = "letsencrypt";

        /// <summary>Its test environment: certificates nobody trusts, and generous rate limits.</summary>
        public const String LetsEncryptStaging  = "letsencrypt-staging";

        private readonly ServerSettings           settings;
        private readonly CLILogger                logger;
        private readonly ACMEClient               client;
        private readonly ACMECertificateManager   manager;
        private readonly HTTP01ChallengeResponder responder   = new();
        private readonly List<HTTPServer>         httpServers = [];
        private readonly CancellationTokenSource  stopping    = new();
        private          Task?                    running;
        private volatile String?                  accountError;

        #endregion

        #region Properties

        /// <summary>Where the account key and the certificate are kept.</summary>
        public String                   Directory      { get; }

        /// <summary>The names the certificate is for.</summary>
        public IReadOnlyList<String>    Names          { get; }

        /// <summary>The certificate to present, with its intermediates; null before the first.</summary>
        public ServerCertificateChain?  Current
            => manager.Current;

        /// <summary>Why there is no new certificate; null when all is well.</summary>
        public String?                  LastError
            => accountError ?? manager.LastError;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// The certificate kept from an earlier start is read here; nothing is
        /// asked of anybody before <see cref="Start"/>.
        /// </summary>
        /// <param name="Settings">The authority, the names, the port.</param>
        /// <param name="DNSClient">What the authority's own name is looked up with.</param>
        /// <param name="Logger">Where renewals and failures are told.</param>
        /// <param name="PollInterval">How long to wait between two looks at an order; Hermod's default when null.</param>
        public ACMEService(ServerSettings  Settings,
                           IDNSClient      DNSClient,
                           CLILogger       Logger,
                           TimeSpan?       PollInterval = null)
        {

            this.settings   = Settings;
            this.logger     = Logger;
            this.Names      = NamesOf(Settings);
            this.Directory  = Path.Combine(Settings.ConfigDirectory, "acme", FolderOf(Settings.AcmeDirectory));

            PrivateFiles.CreateDirectory(Path.Combine(Settings.ConfigDirectory, "acme"));
            PrivateFiles.CreateDirectory(Directory);

            this.client     = new ACMEClient(
                                  DirectoryURL(Settings.AcmeDirectory)!,
                                  ACMEAccountKey.LoadOrCreate(Path.Combine(Directory, "account.pem")),
                                  PollInterval:  PollInterval,
                                  DNSClient:     DNSClient
                              );

            // An authority that does not take the kind of key names those it does,
            // and the client makes one of them.
            client.OnAccountKeyChanged += key => {

                var path = Path.Combine(Directory, "account.pem");

                using (var writer = new StreamWriter(PrivateFiles.Create(path + ".new")))
                    writer.Write(key.ToPem());

                File.Move(path + ".new", path, overwrite: true);

            };

            this.manager    = new ACMECertificateManager(client, Names, [ responder ], Directory);

            manager.OnRenewed       += certificate => logger.Log(LogLevel.Info,  $"A new certificate for {String.Join(", ", Names)}, valid until " +
                                                                                 $"{certificate.Chain.Certificate.NotAfter:yyyy-MM-dd}: presented from now on.");
            manager.OnRenewalFailed += reason      => logger.Log(LogLevel.Error, $"No new certificate for {String.Join(", ", Names)}: {reason} " +
                                                                                 (Current is { } kept
                                                                                      ? $"The one there is stays, valid until {kept.Certificate.NotAfter:yyyy-MM-dd}. "
                                                                                      : "") +
                                                                                 "Trying again later.");

        }

        #endregion


        #region Start()

        /// <summary>
        /// Answer on the http-01 port - an exception where it cannot be bound -
        /// and see to the certificate in the background.
        /// </summary>
        public async Task Start()
        {

            foreach (var address in settings.ListenAddresses)
            {

                var httpServer = new HTTPServer(
                                     IPAddress:  IPAddress.Parse(address.ToString()),
                                     TCPPort:    IPPort.Parse(settings.AcmePort)
                                 );

                httpServers.Add(httpServer);
                responder.RegisterAt(httpServer);

                await httpServer.Start();

            }

            running = Task.Run(Run);

        }

        #endregion

        #region (private) Run()

        private async Task Run()
        {

            var wait = TimeSpan.FromMinutes(1);

            while (!stopping.IsCancellationRequested)
            {
                try
                {

                    // The account there is, or a new one: the same request.
                    await client.CreateAccountAsync(
                              settings.AcmeContact is String contact ? [ contact ] : null,
                              TermsOfServiceAgreed:  settings.AcmeAgreeToTerms,
                              CancellationToken:     stopping.Token
                          );

                    accountError = null;

                    await manager.StartAsync(stopping.Token);

                    return;

                }
                catch (OperationCanceledException) when (stopping.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception e)
                {

                    accountError = e.Message;
                    logger.Log(LogLevel.Error, $"No account at {settings.AcmeDirectory}: {e.Message} Trying again in {wait.TotalMinutes:0} minute(s).");

                    try
                    {
                        await Task.Delay(wait, stopping.Token);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }

                    wait = TimeSpan.FromMinutes(Math.Min(60, wait.TotalMinutes * 2));

                }
            }

        }

        #endregion


        #region (static) DirectoryURL(Text)

        /// <summary>
        /// The URL of an authority's directory: Let's Encrypt by name, any other
        /// by its URL - https, or http on this host. Null for anything else.
        /// </summary>
        public static Uri? DirectoryURL(String Text)

            => Text.ToLowerInvariant() switch {
                   LetsEncrypt         => ACMEClient.LetsEncrypt,
                   LetsEncryptStaging  => ACMEClient.LetsEncryptStaging,
                   _ => Uri.TryCreate(Text, UriKind.Absolute, out var url) &&
                        (url.Scheme == Uri.UriSchemeHttps || url.Scheme == Uri.UriSchemeHttp && url.IsLoopback)
                            ? url
                            : null
               };

        #endregion

        #region (static) NamesOf(Settings)

        /// <summary>
        /// The names a certificate is asked for: those named, or the hostname.
        /// </summary>
        public static IReadOnlyList<String> NamesOf(ServerSettings Settings)

            => Settings.AcmeNames.Count > 0
                   ? Settings.AcmeNames
                   : [ Settings.Hostname ];

        #endregion

        #region (static) WhyNot(Settings)

        /// <summary>
        /// What stands in the way of a certificate from these settings, or null.
        /// </summary>
        public static String? WhyNot(ServerSettings Settings)
        {

            if (!Settings.AcmeAgreeToTerms)
                return "A certificate authority issues only to who agrees to its terms of service - Let's Encrypt's are at " +
                       "https://letsencrypt.org/repository/. Read them, and say so with --acme-agree-tos, or with " +
                       "acme.agreeToTerms in the configuration file.";

            if (Settings.CertificatePath is not null)
                return "--acme fetches the server's certificate, --certificate names one: it is one or the other.";

            if (DirectoryURL(Settings.AcmeDirectory) is null)
                return $"'{Settings.AcmeDirectory}' is no certificate authority: {LetsEncrypt}, {LetsEncryptStaging}, or the https URL of an ACME directory.";

            if (NamesOf(Settings).FirstOrDefault(name => !name.Contains('.') || name.EndsWith(".localdomain") || System.Net.IPAddress.TryParse(name, out _)) is String name)
                return $"No certificate authority issues for '{name}': --hostname has to be the name this server has in the DNS.";

            return null;

        }

        #endregion

        #region (private static) FolderOf(Authority)

        private static String FolderOf(String Authority)

            => DirectoryURL(Authority) is Uri url && Authority.Contains("://")
                   ? String.Concat($"{url.Authority}{url.AbsolutePath}".Select(c => Char.IsAsciiLetterOrDigit(c) || c is '.' or '-' ? c : '_'))
                   : Authority.ToLowerInvariant();

        #endregion


        #region DisposeAsync()

        /// <summary>
        /// Stop answering and renewing. The certificate stays, for the next start.
        /// </summary>
        public async ValueTask DisposeAsync()
        {

            await stopping.CancelAsync();

            if (running is not null)
                await running;

            await manager.DisposeAsync();

            foreach (var httpServer in httpServers)
                await httpServer.DisposeAsync();

            client.  Dispose();
            stopping.Dispose();

        }

        #endregion

    }

}
