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
using org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI.Systemd;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI.Tests
{

    /// <summary>
    /// A smarthost given by its name - --smarthost relay.test:port - as most are:
    /// the name is resolved with the server's own DNS client, never with the
    /// resolver of the operating system, and the mail goes to the address it
    /// has. Here a DNS server on the loopback knows "relay.test", and a second
    /// server is the smarthost.
    /// </summary>
    [TestFixture]
    public class SmartHostTests
    {

        #region Data

        private String                            directory  = "";
        private Socket?                           dnsSocket;
        private DNSServer?                        dns;
        private readonly ConcurrentQueue<String>  asked      = [];

        #endregion

        #region SetUp() / TearDown()

        [SetUp]
        public async Task SetUp()
        {

            directory  = Path.Combine(Path.GetTempPath(), "SMTPServerCLITests", Guid.NewGuid().ToString("N"));
            asked.Clear();

            // "relay.test" is the loopback; nothing else in "test." exists.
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
                             Add(new A  (DomainName.        Parse("relay.test."),
                                         DNSQueryClasses.IN,
                                         TimeSpan.          FromSeconds(300),
                                         IPv4Address.       Localhost));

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


        #region (private) Start(Name, Configure)

        private async Task<SMTPServerInstance> Start(String Name, Action<ServerSettings>? Configure = null)
        {

            var settings = new ServerSettings {
                               Hostname         = $"{Name}.example.org",
                               Port             = FreePort(),
                               SubmissionPort   = 0,
                               ImplicitTlsPort  = 0,
                               SSHEnabled       = false,
                               Service          = SystemdService.None,
                               ConfigDirectory  = Path.Combine(directory, Name, "config"),
                               MailStoragePath  = Path.Combine(directory, Name, "mailstore"),
                               ConsoleLogLevel  = null
                           };

            Configure?.Invoke(settings);

            var server = new SMTPServerInstance(settings, new CLILogger(null));

            // Every name the server looks up goes to the DNS server above -
            // none to a name server elsewhere.
            server.DNSClient.SetDNSServers([ new DNSServerConfig(IPv4Address.Localhost,
                                                                 IPPort.Parse((UInt16) ((IPEndPoint) dnsSocket!.LocalEndPoint!).Port)) ]);

            await server.Start();

            return server;

        }

        #endregion


        #region TheMailGoesToTheSmartHostItsNameResolvesTo()

        /// <summary>
        /// --smarthost relay.test:port: "relay.test" is asked of the server's DNS
        /// client, and the message arrives at the smarthost on the address it
        /// resolves to - stored there, as for one of its local domains.
        /// </summary>
        [Test]
        [CancelAfter(60_000)]
        public async Task TheMailGoesToTheSmartHostItsNameResolvesTo(CancellationToken CancellationToken)
        {

            await using var relay   = await Start("relay",  settings => settings.LocalDomains = [ "example.net" ]);
            await using var sender  = await Start("sender", settings => {
                                                                settings.LocalDomains  = [ "example.com" ];
                                                                settings.SmartHost     = "relay.test";
                                                                settings.SmartHostPort = relay.Settings.Port;
                                                            });

            relay.Users.SetPassword("bob", UsersFile.MakeUpPassword(), MustExist: false);

            using var cli = new SMTPCLI(sender);

            var queued = await cli.Execute("testmail bob@example.net", CancellationToken);

            Assert.That(queued, Has.Some.Contains("via relay.test"), String.Join(" | ", queued));

            while (!MailboxCommand.Messages(relay).Any())
                await Task.Delay(100, CancellationToken);

            var stored = await File.ReadAllTextAsync(MailboxCommand.Messages(relay).Single(), CancellationToken);

            Assert.Multiple(() => {
                Assert.That(asked,                                     Has.Some.EqualTo("relay.test"), "the smarthost's name was not asked of the server's DNS client");
                Assert.That(stored,                                    Does.Contain("Subject: Test from sender.example.org"));
                Assert.That(stored,                                    Does.Contain("DKIM-Signature:"));
                Assert.That(MailboxCommand.Messages(sender),           Is.Empty, "the sender stored what it was to relay");
            });

        }

        #endregion


        #region ASmartHostWhoseNameDoesNotResolve_KeepsTheMailQueued()

        /// <summary>
        /// A smarthost name nobody knows - NXDOMAIN, from the server's own DNS
        /// client - is this server's setting gone wrong, not the recipient's
        /// fault: the message stays in the queue to be tried again, and nothing
        /// failed for good, nor was a bounce made of it.
        /// </summary>
        [Test]
        [CancelAfter(60_000)]
        public async Task ASmartHostWhoseNameDoesNotResolve_KeepsTheMailQueued(CancellationToken CancellationToken)
        {

            await using var sender = await Start("sender", settings => {
                                                               settings.LocalDomains   = [ "example.com" ];
                                                               settings.SmartHost      = "nowhere.test";
                                                               settings.SmartHostPort  = 2525;
                                                           });

            using var cli = new SMTPCLI(sender);

            await cli.Execute("testmail bob@example.net", CancellationToken);

            while (!asked.Contains("nowhere.test"))
                await Task.Delay(100, CancellationToken);

            // Time for the attempt to end, and for a bounce, were one made.
            await Task.Delay(1000, CancellationToken);

            var failed = await sender.MailQueue.GetFailedAsync(10, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(failed.Select(mail => mail.LastError),                         Is.Empty, "the message failed for good");
                Assert.That(sender.MailQueue.GetQueueLengthAsync(CancellationToken).Result,  Is.EqualTo(1), "the message left the queue");
                Assert.That(MailboxCommand.Messages(sender),                                 Is.Empty, "a bounce was made of a temporary failure");
            });

        }

        #endregion


        #region ABounceForALocalSender_StaysHere()

        /// <summary>
        /// The smarthost refuses the recipient for good: the bounce goes to the
        /// sender, postmaster@example.com - one of this server's own domains -
        /// and lands in its own mail store, not at the smarthost again, nor at
        /// an MX that is this server.
        /// </summary>
        [Test]
        [CancelAfter(60_000)]
        public async Task ABounceForALocalSender_StaysHere(CancellationToken CancellationToken)
        {

            // The relay is the final stop for example.net alone: it does not
            // relay to example.org for anybody unknown.
            await using var relay   = await Start("relay",  settings => settings.LocalDomains = [ "example.net" ]);
            await using var sender  = await Start("sender", settings => {
                                                                settings.LocalDomains  = [ "example.com" ];
                                                                settings.SmartHost     = "relay.test";
                                                                settings.SmartHostPort = relay.Settings.Port;
                                                            });

            using var cli = new SMTPCLI(sender);

            await cli.Execute("testmail bob@example.org postmaster@example.com", CancellationToken);

            // Stored, and done with: the queue is empty once the bounce is in
            // the store, and the store holds it whole.
            while (!MailboxCommand.Messages(sender).Any() ||
                   await sender.MailQueue.GetQueueLengthAsync(CancellationToken) > 0)
                await Task.Delay(100, CancellationToken);

            var bounce = await File.ReadAllTextAsync(MailboxCommand.Messages(sender).Single(), CancellationToken);

            Assert.Multiple(() => {
                Assert.That(bounce,                          Does.Contain("Return-Path: <>"));
                Assert.That(bounce,                          Does.Contain("X-Envelope-To: postmaster@example.com"));
                Assert.That(bounce,                          Does.Contain("bob@example.org"));
                Assert.That(MailboxCommand.Messages(relay),  Is.Empty, "the bounce went to the smarthost");
            });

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
