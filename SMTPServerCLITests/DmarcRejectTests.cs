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
using System.Net.Sockets;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI.Tests
{

    /// <summary>
    /// "checks.dmarcReject", from the line in smtpserver.json to what a client
    /// gets whose mail fails DMARC. A DNS server on the loopback publishes
    /// p=reject for client.test, and p=quarantine for other.test.
    /// </summary>
    [TestFixture]
    public class DmarcRejectTests
    {

        #region Data

        private String      directory  = "";
        private Socket?     dnsSocket;
        private DNSServer?  dns;

        #endregion

        #region SetUp() / TearDown()

        [SetUp]
        public async Task SetUp()
        {

            directory  = TestServer.NewFolder();

            static TXT Policy(String Domain, String Record)
                => new (DNSServiceName.Parse($"_dmarc.{Domain}."), DNSQueryClasses.IN, TimeSpan.FromSeconds(300), Record);

            var zone   = new InMemoryDNSZone().
                             Add(new SOA(DomainName.        Parse("test."),
                                         DNSQueryClasses.IN,
                                         TimeSpan.          FromSeconds(300),
                                         DomainName.        Parse("ns.test."),
                                         SimpleEMailAddress.Parse("hostmaster@test"),
                                         1,
                                         TimeSpan.          FromSeconds(3600),
                                         TimeSpan.          FromSeconds(600),
                                         TimeSpan.          FromSeconds(86400),
                                         TimeSpan.          FromSeconds(300))).
                             Add(Policy("client.test", "v=DMARC1; p=reject")).
                             Add(Policy("other.test",  "v=DMARC1; p=quarantine"));

            // A UDP socket of a port of its own, handed to the DNS server, so
            // that the port is known before it starts.
            dnsSocket  = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            dnsSocket.Bind(new IPEndPoint(System.Net.IPAddress.Loopback, 0));

            dns        = new DNSServer(new AuthoritativeDNSRequestHandler(zone),
                                       new DNSServerOptions {
                                           EnableUDPUnicast             = true,
                                           EnableUDPMulticast           = false,
                                           EnableTCPUnicast             = false,
                                           InheritedUDPUnicastSockets   = [ dnsSocket ]
                                       });

            await dns.Start();

        }

        [TearDown]
        public async Task TearDown()
        {

            if (dns is not null)
                await dns.Stop();

            dnsSocket?.Dispose();

            try { Directory.Delete(directory, true); } catch { }

        }

        #endregion

        #region (private) Start(JSON)

        /// <summary>
        /// A server with a configuration file, whose name server is the one above.
        /// </summary>
        private Task<TestServer> Start(String JSON)
        {

            var file = Path.Combine(directory, ConfigurationFile.FileName);

            File.WriteAllText(file, JSON);

            return TestServer.Start(settings => Assert.That(ConfigurationFile.Load(file, settings), Is.Empty),
                                    Path.Combine(directory, "server"),
                                    (UInt16) ((IPEndPoint) dnsSocket!.LocalEndPoint!).Port);

        }

        #endregion

        #region (private static) Stored(Server, From)

        /// <summary>
        /// The one stored message of a sender.
        /// </summary>
        private static String Stored(TestServer Server, String From)

            => Directory.GetFiles(Server.Instance.Settings.MailStoragePath, "*.eml", SearchOption.AllDirectories).
                         Select(File.ReadAllText).
                         Single(mail => mail.Contains($"From: {From}"));

        #endregion


        #region SwitchedOn_PRejectRefuses_ButNotThePostmastersMail()

        /// <summary>
        /// 550 for what fails DMARC under p=reject, and for nothing else: a domain
        /// that says p=quarantine has its mail marked, and the postmaster gets
        /// even what is refused to others (RFC 5321 4.5.1).
        /// </summary>
        [Test]
        [CancelAfter(30_000)]
        public async Task SwitchedOn_PRejectRefuses_ButNotThePostmastersMail(CancellationToken CancellationToken)
        {

            await using var server  = await Start("""{ "checks": { "dmarcReject": true } }""");
            using var client        = await server.Connect(CancellationToken);

            var refused       = await client.Send("alice@client.test", "admin@example.org");
            var toPostmaster  = await client.Send("carol@client.test", "postmaster@example.org");
            var quarantined   = await client.Send("dave@other.test",   "admin@example.org");
            var config        = await server.Type("config");

            Assert.Multiple(() => {
                Assert.That(refused,                                 Does.StartWith("550").And.Contain("5.7.1").And.Contain("client.test"));
                Assert.That(toPostmaster,                            Does.StartWith("250"));
                Assert.That(quarantined,                             Does.StartWith("250"));
                Assert.That(Stored(server, "carol@client.test"),     Does.Contain("X-DMARC-Quarantine: true"));
                Assert.That(Stored(server, "dave@other.test"),       Does.Contain("X-DMARC-Quarantine: true"));
                Assert.That(config,                                  Has.Some.Contains("what fails DMARC under p=reject is refused"));
            });

        }

        #endregion

        #region WithoutIt_PRejectMarks()

        /// <summary>
        /// The default is RFC 9989's (section 7.4): taken, and marked.
        /// </summary>
        [Test]
        [CancelAfter(30_000)]
        public async Task WithoutIt_PRejectMarks(CancellationToken CancellationToken)
        {

            await using var server  = await Start("{ }");
            using var client        = await server.Connect(CancellationToken);

            var taken   = await client.Send("alice@client.test", "admin@example.org");
            var config  = await server.Type("config");

            Assert.Multiple(() => {
                Assert.That(taken,                                Does.StartWith("250"));
                Assert.That(Stored(server, "alice@client.test"),  Does.Contain("X-DMARC-Quarantine: true"));
                Assert.That(config,                               Has.None.Contains("p=reject"));
            });

        }

        #endregion

        #region WithoutTheCheck_ItEndsTheStart()

        /// <summary>
        /// Who has refused what nobody looks at believes in a protection that is
        /// none.
        /// </summary>
        [Test]
        public void WithoutTheCheck_ItEndsTheStart()
        {

            Assert.Multiple(() => {
                Assert.That(Program.Parse([], new ServerSettings { RejectOnDmarcPolicy = true, VerifyDmarc = false }),  Is.EqualTo(2));
                Assert.That(Program.Parse([], new ServerSettings { RejectOnDmarcPolicy = true }),                       Is.Null);
            });

        }

        #endregion

    }

}
