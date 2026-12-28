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

using org.GraphDefined.Vanaheimr.Hermod.Tests.ACME;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI.Tests
{

    /// <summary>
    /// A certificate from an ACME certificate authority - Hermod's test one, on
    /// 127.0.0.1, which looks at the http-01 challenge as a real one does.
    /// </summary>
    [TestFixture]
    public class ACMETests
    {

        #region (private static) Configure(Authority) / Start(Authority, Directory = null)

        private static Action<ServerSettings> Configure(TestACMEServer Authority)

            => settings => {
                   settings.AcmeEnabled       = true;
                   settings.AcmeAgreeToTerms  = true;
                   settings.AcmeDirectory     = Authority.DirectoryURL.ToString();
                   settings.AcmePort          = Authority.HTTP01Port;
               };

        private static async Task<X509Certificate2> Presented(TestServer Server, CancellationToken CancellationToken)
        {

            using var client = await Server.Connect(CancellationToken);

            Assert.That(await client.Say("STARTTLS"), Does.StartWith("220"));
            await client.StartTls();

            return X509CertificateLoader.LoadCertificate(client.ServerCertificate!.RawData);

        }

        #endregion


        #region TheCertificateIsFetched_PresentedWithoutARestart_AndKept()

        /// <summary>
        /// The server starts at once with its self-signed certificate, and presents
        /// the authority's from the first handshake after it came - with its
        /// intermediate, so that who knows the root alone trusts it. A second start
        /// asks for no other one.
        /// </summary>
        [Test]
        [CancelAfter(60_000)]
        public async Task TheCertificateIsFetched_PresentedWithoutARestart_AndKept(CancellationToken CancellationToken)
        {

            await using var authority  = await TestACMEServer.StartAsync();
            authority.HTTP01Port       = TestServer.FreePort();

            var directory              = TestServer.NewFolder();
            String thumbprint;

            await using (var server = await TestServer.Start(Configure(authority), directory))
            {

                Assert.That(server.Instance.ACME, Is.Not.Null);

                while (server.Instance.ACME!.Current is null)
                    await Task.Delay(50, CancellationToken);

                using var presented = await Presented(server, CancellationToken);
                thumbprint          = presented.Thumbprint;

                var status  = await server.Type("status");
                var dns     = await server.Type("dns");
                var chain   = server.Instance.ACME.Current!;

                using var verify = new X509Chain();
                verify.ChainPolicy.TrustMode         = X509ChainTrustMode.CustomRootTrust;
                verify.ChainPolicy.RevocationMode    = X509RevocationMode.NoCheck;
                verify.ChainPolicy.CustomTrustStore.Add(authority.Root);
                verify.ChainPolicy.ExtraStore.AddRange(chain.Intermediates);

                Assert.Multiple(() => {
                    Assert.That(presented.Issuer,                               Is.EqualTo(authority.Intermediate.Subject));
                    Assert.That(presented.MatchesHostname("mail.example.org"),  Is.True);
                    Assert.That(chain.HasIntermediates,                         Is.True);
                    Assert.That(verify.Build(presented),                        Is.True);
                    Assert.That(authority.Validations,                          Is.Not.Empty, "the authority asked on the http-01 port");
                    Assert.That(server.Instance.CertificateSelfSigned,          Is.False);
                    Assert.That(status,                                         Has.Some.Contains("renewed while the server runs"));
                    Assert.That(dns,                                            Has.None.Contains("IN TLSA"), "a renewal would make it wrong");
                });

                if (!OperatingSystem.IsWindows())
                    Assert.That(Directory.EnumerateFiles(server.Instance.ACME.Directory).Where(file => file.EndsWith("key.pem") || file.EndsWith("account.pem")).
                                          Where(PrivateFiles.IsOpenToOthers),
                                Is.Empty);

                // For the next start: everything is on disk; TestServer deletes the folder it was given.
                CopyAway(server.Instance.Settings.ConfigDirectory, directory + "-kept");

            }

            var orders = authority.Orders;

            await using (var again = await TestServer.Start(settings => {
                                         Configure(authority)(settings);
                                         settings.ConfigDirectory = directory + "-kept";
                                     }))
            {

                using var second = await Presented(again, CancellationToken);

                // Time for an order, were one made.
                await Task.Delay(500, CancellationToken);

                Assert.Multiple(() => {
                    Assert.That(second.Thumbprint,  Is.EqualTo(thumbprint), "the one kept, from the first handshake on");
                    Assert.That(authority.Orders,   Is.EqualTo(orders));
                });

            }

            Directory.Delete(directory + "-kept", true);

        }

        private static void CopyAway(String From, String To)
        {
            foreach (var file in Directory.EnumerateFiles(From, "*", SearchOption.AllDirectories))
            {
                var copy = Path.Combine(To, Path.GetRelativePath(From, file));
                Directory.CreateDirectory(Path.GetDirectoryName(copy)!);
                File.Copy(file, copy);
            }
        }

        #endregion

        #region WithoutTheAuthority_MailGoesOn()

        /// <summary>
        /// Nobody answers at the authority's address: the server is up, presents
        /// its self-signed certificate, says what is wrong - and stops when asked.
        /// </summary>
        [Test]
        [CancelAfter(60_000)]
        public async Task WithoutTheAuthority_MailGoesOn(CancellationToken CancellationToken)
        {

            await using var server = await TestServer.Start(settings => {
                                         settings.AcmeEnabled       = true;
                                         settings.AcmeAgreeToTerms  = true;
                                         settings.AcmeDirectory     = $"http://127.0.0.1:{TestServer.FreePort()}/directory";
                                         settings.AcmePort          = TestServer.FreePort();
                                     });

            while (server.Instance.ACME!.LastError is null)
                await Task.Delay(50, CancellationToken);

            using var presented = await Presented(server, CancellationToken);
            var status          = await server.Type("status");

            Assert.Multiple(() => {
                Assert.That(presented.Subject,  Is.EqualTo(presented.Issuer), "self-signed");
                Assert.That(status,             Has.Some.Contains("the last attempt failed"));
            });

        }

        #endregion

        #region BothFamiliesAreAnswered()

        /// <summary>
        /// An authority asks by IPv6 first where the name has an AAAA record.
        /// </summary>
        [Test]
        [CancelAfter(60_000)]
        public async Task BothFamiliesAreAnswered(CancellationToken CancellationToken)
        {

            if (!System.Net.Sockets.Socket.OSSupportsIPv6)
                Assert.Ignore("No IPv6 here.");

            await using var server = await TestServer.Start(settings => {
                                         settings.ListenAddresses   = [ System.Net.IPAddress.Any, System.Net.IPAddress.IPv6Any ];
                                         settings.AcmeEnabled       = true;
                                         settings.AcmeAgreeToTerms  = true;
                                         settings.AcmeDirectory     = $"http://127.0.0.1:{TestServer.FreePort()}/directory";
                                         settings.AcmePort          = TestServer.FreePort();
                                     });

            using var http = new HttpClient();

            foreach (var host in new[] { "127.0.0.1", "[::1]" })
            {
                using var response = await http.GetAsync($"http://{host}:{server.Instance.Settings.AcmePort}/.well-known/acme-challenge/unknown", CancellationToken);
                Assert.That((Int32) response.StatusCode, Is.EqualTo(404), host);
            }

        }

        #endregion

        #region WhatNoAuthorityWouldTake_IsRefusedAtTheStart(...)

        [TestCase("--acme --hostname mail.example.org",                                                                "--acme-agree-tos")]
        [TestCase("--acme --acme-agree-tos",                                                                           "No certificate authority issues for 'localhost'")]
        [TestCase("--acme --acme-agree-tos --hostname mail.example.org --acme-directory http://ca.example.org/dir",    "is no certificate authority")]
        [TestCase("--acme --acme-agree-tos --hostname mail.example.org --acme-port 2525",                              "have to differ")]
        [TestCase("--acme --acme-agree-tos --hostname mail.example.org --acme-contact me",                             "is no address")]
        public void WhatNoAuthorityWouldTake_IsRefusedAtTheStart(String Switches, String Said)
        {

            var error     = Console.Error;
            var captured  = new StringWriter();

            Console.SetError(captured);

            try
            {
                Assert.That(Program.Parse(Switches.Split(' '), new ServerSettings()), Is.EqualTo(2));
            }
            finally
            {
                Console.SetError(error);
            }

            Assert.That(captured.ToString().ReplaceLineEndings(" "), Does.Contain(Said));

        }

        #endregion

        #region TheSwitches_AndTheUnit()

        [Test]
        public void TheSwitches_AndTheUnit()
        {

            var settings  = new ServerSettings();
            var switches  = "--acme --acme-agree-tos --acme-directory letsencrypt-staging --acme-contact hostmaster@example.org --hostname mail.example.org".Split(' ');

            Assert.That(Program.Parse(switches, settings), Is.Null);

            Assert.Multiple(() => {
                Assert.That(settings.AcmeEnabled,                              Is.True);
                Assert.That(settings.AcmePort,                                 Is.EqualTo(80));
                Assert.That(ACMEService.DirectoryURL(settings.AcmeDirectory),  Is.EqualTo(new Uri("https://acme-staging-v02.api.letsencrypt.org/directory")));
                Assert.That(ACMEService.NamesOf(settings),                     Is.EqualTo(new[] { "mail.example.org" }));
                Assert.That(Systemd.SystemdUnit.Service(settings, switches),   Does.Contain("AmbientCapabilities=CAP_NET_BIND_SERVICE"), "for port 80, though 2525 needs none");
            });

        }

        #endregion

    }

}
