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

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI.Tests
{

    /// <summary>
    /// Where the SMTP ports are bound: what --listen makes of the settings,
    /// and a server bound where it was told, and nowhere else.
    /// </summary>
    [TestFixture]
    public class ListenTests
    {

        private String directory = "";

        [SetUp]
        public void SetUp()
            => directory = Path.Combine(Path.GetTempPath(), "SMTPServerCLITests", Guid.NewGuid().ToString("N"));

        [TearDown]
        public void TearDown()
        {
            try { Directory.Delete(directory, true); } catch { }
        }


        private static (Int32? ExitCode, ServerSettings Settings) Parse(params String[] Arguments)
        {

            var settings  = new ServerSettings();
            var error     = Console.Error;

            try
            {
                Console.SetError(TextWriter.Null);
                return (Program.Parse(Arguments, settings), settings);
            }
            finally
            {
                Console.SetError(error);
            }

        }


        [Test]
        public void WithoutListenEveryIPv4AddressIsBound()

            => Assert.That(Parse().Settings.ListenAddresses, Is.EqualTo(new[] { System.Net.IPAddress.Any }));

        [TestCase(new[] { "--listen", "any" },                                              new[] { "0.0.0.0", "::" })]
        [TestCase(new[] { "--listen", "127.0.0.1" },                                        new[] { "127.0.0.1" })]
        [TestCase(new[] { "--listen", "[::1]", "--listen", "192.0.2.25" },                  new[] { "::1", "192.0.2.25" })]
        [TestCase(new[] { "--listen", "::", "--listen", "any", "--listen", "0.0.0.0" },     new[] { "::", "0.0.0.0" })]
        public void ListenReplacesTheAddressesOnce(String[] Arguments, String[] Expected)
        {

            var (exitCode, settings) = Parse(Arguments);

            Assert.That(exitCode,                                                     Is.Null);
            Assert.That(settings.ListenAddresses.Select(address => address.ToString()), Is.EqualTo(Expected));

        }

        [TestCase("--listen")]
        [TestCase("--listen", "1")]                                         // IPAddress.TryParse would take it for 0.0.0.1
        [TestCase("--listen", "localhost")]                                 // a name, not an address
        [TestCase("--listen", "mail.example.org")]
        [TestCase("--listen", "300.1.2.3")]
        public void WhatIsNoAddressEndsWithTwo(params String[] Arguments)

            => Assert.That(Parse(Arguments).ExitCode, Is.EqualTo(2));


        /// <summary>
        /// Bound to the IPv4 loopback with ports the system chose: the server
        /// says which, greets there - and not on the IPv6 loopback, where a
        /// server bound to every address would have.
        /// </summary>
        [Test]
        [CancelAfter(30_000)]
        public async Task AServerBoundToTheLoopbackAnswersThereOnly(CancellationToken CancellationToken)
        {

            var settings = new ServerSettings {
                               Hostname         = "mail.example.org",
                               ListenAddresses  = [ System.Net.IPAddress.Loopback ],
                               Port             = 0,
                               SubmissionPort   = 0,
                               ImplicitTlsPort  = 0,
                               SSHEnabled       = false,
                               ConfigDirectory  = Path.Combine(directory, "config"),
                               MailStoragePath  = Path.Combine(directory, "mailstore"),
                               ConsoleLogLevel  = null
                           };

            await using var server = new SMTPServerInstance(settings, new CLILogger(null));

            await server.Start();

            Assert.That(server.MtaEndPoints,         Has.Count.EqualTo(1));
            Assert.That(server.SubmissionEndPoints,  Has.Count.EqualTo(1));

            var mta = server.MtaEndPoints[0];

            Assert.Multiple(() => {
                Assert.That(mta.Address,                                       Is.EqualTo(System.Net.IPAddress.Loopback));
                Assert.That(mta.Port,                                          Is.Not.Zero);
                Assert.That(server.SubmissionEndPoints[0].Port,                Is.Not.EqualTo(mta.Port));
                Assert.That(server.Listeners().First().Value,                  Does.StartWith($"port {mta.Port} "));
                Assert.That(server.Listeners().Single(l => l.Label == "addresses").Value,
                                                                               Is.EqualTo("127.0.0.1 (this host only)"));
            });

            Assert.That(await Greeting(mta, CancellationToken), Does.StartWith("220 mail.example.org"));

            if (Socket.OSSupportsIPv6)
                Assert.That(async () => await Greeting(new IPEndPoint(System.Net.IPAddress.IPv6Loopback, mta.Port), CancellationToken),
                            Throws.InstanceOf<SocketException>());

        }

        private static async Task<String?> Greeting(IPEndPoint EndPoint, CancellationToken CancellationToken)
        {

            using var tcp = new TcpClient(EndPoint.AddressFamily);

            await tcp.ConnectAsync(EndPoint, CancellationToken);

            return await new StreamReader(tcp.GetStream(), Encoding.ASCII).ReadLineAsync(CancellationToken);

        }

    }

}
