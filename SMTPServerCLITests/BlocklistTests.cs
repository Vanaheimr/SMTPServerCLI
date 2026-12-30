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
using System.Collections.Concurrent;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI.Tests
{

    /// <summary>
    /// DNS blocklists (RFC 5782), from the lines in smtpserver.json to what a
    /// client gets that one names. A DNS server on the loopback is the list
    /// "bl.test", and names 127.0.0.9.
    /// </summary>
    /// <remarks>
    /// Not 127.0.0.1, which a client on the loopback usually is: a list "MUST NOT
    /// contain an entry for 127.0.0.1" (section 5), and one that does is not used.
    /// </remarks>
    [TestFixture]
    public class BlocklistTests
    {

        #region Data

        private static readonly System.Net.IPAddress  listed     = System.Net.IPAddress.Parse("127.0.0.9");
        private static readonly System.Net.IPAddress  unlisted   = System.Net.IPAddress.Parse("127.0.0.10");

        private String                                directory  = "";
        private Socket?                               dnsSocket;
        private DNSServer?                            dns;
        private readonly ConcurrentQueue<String>      asked      = [];

        /// <summary>
        /// What a list gives a customer as a label of its zone.
        /// </summary>
        private const String                          key        = "abcd2345efgh6789ijkl2345mn";

        #endregion

        #region SetUp() / TearDown()

        [SetUp]
        public async Task SetUp()
        {

            directory  = TestServer.NewFolder();
            asked.Clear();

            static A Entry(String Name, String Answer)
                => new (DomainName.Parse(Name), DNSQueryClasses.IN, TimeSpan.FromSeconds(300), IPv4Address.Parse(Answer));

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
                             Add(Entry("2.0.0.127.bl.test.", "127.0.0.2")).   // the test entry every list has
                             Add(Entry("9.0.0.127.bl.test.", "127.0.0.4")).
                             Add(Entry($"2.0.0.127.{key}.bl.test.", "127.0.0.2")).
                             Add(Entry($"9.0.0.127.{key}.bl.test.", "127.0.0.4"));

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

            dns.OnDNSRequestReceived += (timestamp, server, serverType, request, ct) => {
                                            foreach (var question in request.Questions)
                                                asked.Enqueue(question.DomainName.ToString().TrimEnd('.'));
                                            return Task.CompletedTask;
                                        };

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
        /// A server with a configuration file, whose name server is the one above,
        /// and which asks about the loopback as if it were any address.
        /// </summary>
        private Task<TestServer> Start(String JSON)
        {

            var file = Path.Combine(directory, ConfigurationFile.FileName);

            File.WriteAllText(file, JSON);

            return TestServer.Start(settings => {
                                        Assert.That(ConfigurationFile.Load(file, settings), Is.Empty);
                                        settings.BlocklistPrivateAddresses = true;
                                    },
                                    Path.Combine(directory, "server"),
                                    (UInt16) ((IPEndPoint) dnsSocket!.LocalEndPoint!).Port);

        }

        #endregion


        #region Reject_RefusesAListedClient_ButForThePostmaster()

        /// <summary>
        /// 554 at RCPT for the client the list names, and for it alone. The
        /// postmaster gets even its mail (RFC 5321 4.5.1): it is where somebody
        /// listed by mistake writes to.
        /// </summary>
        [Test]
        [CancelAfter(30_000)]
        public async Task Reject_RefusesAListedClient_ButForThePostmaster(CancellationToken CancellationToken)
        {

            await using var server  = await Start("""{ "blocklists": { "zones": [ "BL.test." ], "action": "reject" } }""");
            using var spammer       = await server.Connect(CancellationToken, listed);
            using var other         = await server.Connect(CancellationToken, unlisted);

            var refused       = await spammer.Send("alice@client.test", "admin@example.org");
            var toPostmaster  = await spammer.Send("alice@client.test", "postmaster@example.org");
            var taken         = await other.  Send("alice@client.test", "admin@example.org");
            var config        = await server.Type("config");

            Assert.Multiple(() => {
                Assert.That(refused,       Does.StartWith("554").And.Contain("[127.0.0.9]").And.Contain("bl.test"));
                Assert.That(toPostmaster,  Does.StartWith("250"));
                Assert.That(taken,         Does.StartWith("250"));
                Assert.That(config,        Has.Some.Contains("bl.test - mail from a client one of them names is refused"));
            });

        }

        #endregion

        #region Mark_TakesTheMail_AndMailboxSaysSo()

        /// <summary>
        /// Without an action, nobody is refused: the message says who names its
        /// client, and with which answer, and so does 'mailbox'.
        /// </summary>
        [Test]
        [CancelAfter(30_000)]
        public async Task Mark_TakesTheMail_AndMailboxSaysSo(CancellationToken CancellationToken)
        {

            await using var server  = await Start("""{ "blocklists": { "zones": [ "bl.test" ] } }""");
            using var spammer       = await server.Connect(CancellationToken, listed);
            using var other         = await server.Connect(CancellationToken, unlisted);

            var marked    = await spammer.Send("alice@client.test", "admin@example.org");
            var unmarked  = await other.  Send("carol@client.test", "admin@example.org");
            var mailbox   = await server.Type("mailbox");
            var config    = await server.Type("config");

            Assert.Multiple(() => {
                Assert.That(marked,    Does.StartWith("250"));
                Assert.That(unmarked,  Does.StartWith("250"));
                Assert.That(mailbox.Single(line => line.Contains("alice@client.test")),  Does.EndWith("[listed: bl.test=127.0.0.4]"));
                Assert.That(mailbox.Single(line => line.Contains("carol@client.test")),  Does.Not.Contain("listed"));
                Assert.That(config,    Has.Some.Contains("bl.test - mail from a client one of them names is marked"));
            });

        }

        #endregion

        #region TheKeyInAZone_IsToldNobody(Action)

        /// <summary>
        /// The list is asked with the key, and named without it wherever somebody
        /// may read it: the client, whoever gets the mail, and the journal, which
        /// has the log and the lines 'config' prints as well.
        /// </summary>
        [TestCase("mark")]
        [TestCase("reject")]
        [CancelAfter(30_000)]
        public async Task TheKeyInAZone_IsToldNobody(String Action, CancellationToken CancellationToken)
        {

            await using var server  = await Start($$"""{ "blocklists": { "zones": [ "{{key}}.bl.test" ], "action": "{{Action}}" } }""");

            var log                 = new ConcurrentQueue<String>();
            using var listener      = server.Instance.Logger.Listen(LogLevel.Debug, (level, line, colour) => log.Enqueue(line));
            using var spammer       = await server.Connect(CancellationToken, listed);

            var toAdmin       = await spammer.Send("alice@client.test", "admin@example.org");
            var toPostmaster  = await spammer.Send("alice@client.test", "postmaster@example.org");
            var mailbox       = await server.Type("mailbox");
            var config        = await server.Type("config");
            var mails         = Directory.GetFiles(server.Instance.Settings.MailStoragePath, "*.eml", SearchOption.AllDirectories).
                                          Select(File.ReadAllText).
                                          ToArray();

            Assert.Multiple(() => {

                Assert.That(asked,         Has.Some.EqualTo($"9.0.0.127.{key}.bl.test").IgnoreCase);

                Assert.That(toAdmin,       Does.StartWith(Action == "reject" ? "554" : "250"));
                Assert.That(toPostmaster,  Does.StartWith("250"));
                Assert.That(mails,         Is.Not.Empty.And.Some.Contains("X-DNSBL: bl.test"));
                Assert.That(mailbox,       Has.Some.Contains("[listed: bl.test=127.0.0.4]"));
                Assert.That(config,        Has.Some.Contains(" bl.test - mail from a client"));

                if (Action == "reject")
                    Assert.That(log,       Has.Some.Contains("is on the DNS blocklist bl.test (127.0.0.4)"));

                Assert.That(new[] { toAdmin, toPostmaster }.Concat(mails).Concat(mailbox).Concat(config).Concat(log),
                            Has.None.Contains(key).IgnoreCase);

            });

        }

        #endregion

        #region AnAccountIsNotAskedAbout()

        /// <summary>
        /// Somebody signed in sends from wherever they are - a hotel, a mobile
        /// network, an address some list names: nobody is asked about it.
        /// </summary>
        [Test]
        [CancelAfter(30_000)]
        public async Task AnAccountIsNotAskedAbout(CancellationToken CancellationToken)
        {

            await using var server = await Start("""{ "blocklists": { "zones": [ "bl.test" ], "action": "reject" } }""");

            server.Instance.Users.SetPassword("bob", "correct horse battery", MustExist: false);

            using var client = await server.SignIn("bob", "correct horse battery", CancellationToken);

            var sent = await client.Send("bob@example.org", "admin@example.org");

            Assert.Multiple(() => {
                Assert.That(sent,   Does.StartWith("250"));
                Assert.That(asked,  Has.None.EndsWith(".bl.test"));
            });

        }

        #endregion

        #region WithoutAList_NobodyIsAsked()

        [Test]
        [CancelAfter(30_000)]
        public async Task WithoutAList_NobodyIsAsked(CancellationToken CancellationToken)
        {

            await using var server = await Start("""{ "blocklists": { "action": "reject" } }""");
            using var client       = await server.Connect(CancellationToken, listed);

            var sent    = await client.Send("alice@client.test", "admin@example.org");
            var config  = await server.Type("config");

            Assert.Multiple(() => {
                Assert.That(sent,    Does.StartWith("250"));
                Assert.That(asked,   Has.None.EndsWith(".bl.test"));
                Assert.That(config,  Has.Some.Matches("DNS blocklists +none"));
            });

        }

        #endregion

    }

}
