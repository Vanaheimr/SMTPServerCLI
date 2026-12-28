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

using System.Net;
using System.Text;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI.Tests
{

    /// <summary>
    /// AUTH EXTERNAL at the submission port: a client certificate pinned with 'user pin'
    /// authenticates its account, and the message is taken - one that is not pinned is no
    /// account, and a client without a certificate goes on as before.
    /// </summary>
    [TestFixture]
    public class ExternalAuthTests
    {

        #region Data

        private String              directory  = "";
        private SMTPServerInstance  server     = null!;

        #endregion

        #region SetUp() / TearDown()

        [SetUp]
        public async Task SetUp()
        {

            directory = Path.Combine(Path.GetTempPath(), "SMTPServerCLITests", Guid.NewGuid().ToString("N"));

            Directory.CreateDirectory(directory);

            server = new SMTPServerInstance(new ServerSettings {
                                                Hostname         = "mail.example.org",
                                                LocalDomains     = [ "example.org" ],
                                                Port             = FreePort(),
                                                SubmissionPort   = FreePort(),
                                                ImplicitTlsPort  = FreePort(),
                                                SSHEnabled       = false,
                                                ConfigDirectory  = Path.Combine(directory, "config"),
                                                MailStoragePath  = Path.Combine(directory, "mailstore"),
                                                ConsoleLogLevel  = null,
                                                Service          = Systemd.SystemdService.None
                                            },
                                            new CLILogger(null));

            await server.Start();

        }

        [TearDown]
        public async Task TearDown()
        {

            await server.DisposeAsync();

            try { Directory.Delete(directory, true); } catch { }

        }

        #endregion


        #region APinnedCertificateSubmits()

        /// <summary>
        /// Pinned at the command line, as openssl prints its fingerprint: the certificate is
        /// offered EXTERNAL, authenticates the account, and the message is taken.
        /// </summary>
        [Test]
        [CancelAfter(30_000)]
        public async Task APinnedCertificateSubmits(CancellationToken CancellationToken)
        {

            using var certificate  = ClientCertificate("CN=alice");
            using var cli          = new SMTPCLI(server);

            // "openssl x509 -noout -fingerprint -sha256" prints it so.
            var openssl  = "sha256 Fingerprint=" + String.Join(":", certificate.GetCertHash(HashAlgorithmName.SHA256).Select(b => b.ToString("X2")));
            var pinned   = await cli.Execute($"user pin admin {openssl}", CancellationToken);
            var listed   = await cli.Execute("user list",                 CancellationToken);

            var replies  = await Submit(certificate, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(pinned.Single(),         Does.StartWith("The certificate authenticates 'admin'"));
                Assert.That(listed,                  Has.Some.Contains("EXTERNAL (1 certificate(s))"));
                Assert.That(replies["EHLO"],         Does.Contain("EXTERNAL"),   "EXTERNAL is offered to a client with a certificate");
                Assert.That(replies["AUTH"],         Does.StartWith("235"));
                Assert.That(replies["DATA"],         Does.StartWith("250"));
                Assert.That(MailboxCommand.Messages(server), Has.Exactly(1).Items);
            });

            var bySHA1    = await cli.Execute($"user unpin admin {certificate.Thumbprint}", CancellationToken);
            var unpinned  = await cli.Execute($"user unpin admin {openssl}",                CancellationToken);
            var again     = await Submit(certificate, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(bySHA1.Single(),    Does.Contain("has no certificate"), "it was pinned by its SHA-256, not its SHA-1");
                Assert.That(unpinned.Single(),  Does.StartWith("The certificate no longer authenticates 'admin'"));
                Assert.That(again["AUTH"],      Does.StartWith("535"));
            });

        }

        #endregion

        #region ACertificateNotPinnedIsNoAccount()

        /// <summary>
        /// A certificate with the account's name, but not pinned for it, authenticates nobody,
        /// and the message is not taken.
        /// </summary>
        [Test]
        [CancelAfter(30_000)]
        public async Task ACertificateNotPinnedIsNoAccount(CancellationToken CancellationToken)
        {

            using var certificate  = ClientCertificate("CN=admin");

            var replies = await Submit(certificate, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(replies["AUTH"],                 Does.StartWith("535"));
                Assert.That(replies["DATA"],                 Does.Not.StartWith("250"));
                Assert.That(MailboxCommand.Messages(server), Is.Empty);
            });

        }

        #endregion

        #region AClientWithoutACertificateGoesOnAsBefore()

        /// <summary>
        /// The server asks for a certificate, it does not require one: a client without completes
        /// the handshake, is not offered EXTERNAL and is refused it.
        /// </summary>
        [Test]
        [CancelAfter(30_000)]
        public async Task AClientWithoutACertificateGoesOnAsBefore(CancellationToken CancellationToken)
        {

            var replies = await Submit(null, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(replies["EHLO"],  Does.StartWith("250"));
                Assert.That(replies["EHLO"],  Does.Not.Contain("EXTERNAL"));
                Assert.That(replies["AUTH"],  Does.StartWith("535"));
            });

        }

        #endregion


        #region (private) Submit(Certificate, CancellationToken)

        /// <summary>
        /// One message for a local recipient over the submission port: STARTTLS with the given
        /// client certificate, EHLO again, AUTH EXTERNAL, and DATA, which the submission port
        /// takes only after an AUTH. The replies by command, multi-line ones joined.
        /// </summary>
        private async Task<Dictionary<String, String>> Submit(X509Certificate2? Certificate, CancellationToken CancellationToken)
        {

            using var tcp  = new TcpClient();
            await tcp.ConnectAsync(System.Net.IPAddress.Loopback, server.Settings.SubmissionPort, CancellationToken);

            Stream stream  = tcp.GetStream();
            var reader     = new StreamReader(stream, Encoding.ASCII);
            var replies    = new Dictionary<String, String>();

            async Task<String> Say(String Command)
            {

                await stream.WriteAsync(Encoding.ASCII.GetBytes(Command + "\r\n"), CancellationToken);

                var lines = new List<String>();
                String? line;
                do
                {
                    line = await reader.ReadLineAsync(CancellationToken);
                    lines.Add(line ?? "(closed)");
                }
                while (line is not null && line.Length > 3 && line[3] == '-');

                return String.Join(" | ", lines);

            }

            await reader.ReadLineAsync(CancellationToken);
            await Say("EHLO client.test");

            Assert.That(await Say("STARTTLS"), Does.StartWith("220"));

            // The server's certificate is the self-signed one of the first start.
            var tls = new SslStream(stream, false, (_, _, _, _) => true);
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
                                                    TargetHost                     = "mail.example.org",
                                                    ClientCertificates             = Certificate is null ? null : [ Certificate ],
                                                    LocalCertificateSelectionCallback = Certificate is null ? null : (_, _, _, _, _) => Certificate
                                                },
                                                CancellationToken);

            stream          = tls;
            reader          = new StreamReader(tls, Encoding.ASCII);

            replies["EHLO"] = await Say("EHLO client.test");
            replies["AUTH"] = await Say("AUTH EXTERNAL =");
            await Say("MAIL FROM:<admin@example.org>");
            await Say("RCPT TO:<admin@example.org>");

            var data        = await Say("DATA");
            replies["DATA"] = data.StartsWith("354")
                                  ? await Say("From: admin@example.org\r\nTo: admin@example.org\r\nSubject: EXTERNAL\r\n\r\nA line.\r\n.")
                                  : data;

            await Say("QUIT");

            return replies;

        }

        #endregion

        #region (private static) ClientCertificate(Subject)

        /// <summary>
        /// A self-signed client certificate with its private key, loaded the way SslStream can
        /// use it on Windows too - an ephemeral key Schannel cannot.
        /// </summary>
        private static X509Certificate2 ClientCertificate(String Subject)
        {

            using var key     = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request       = new CertificateRequest(Subject, key, HashAlgorithmName.SHA256);

            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.2") ], false));

            using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

            return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), null);

        }

        #endregion

        #region (private static) FreePort()

        private static UInt16 FreePort()
        {

            var listener = new TcpListener(System.Net.IPAddress.Loopback, 0);

            listener.Start();

            var port = (UInt16) ((IPEndPoint) listener.LocalEndpoint).Port;

            listener.Stop();

            return port;

        }

        #endregion

    }

}
