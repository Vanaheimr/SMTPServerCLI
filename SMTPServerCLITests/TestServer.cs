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

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI.Tests
{

    /// <summary>
    /// A server in a folder of its own, on free ports, for one test.
    /// </summary>
    public sealed class TestServer : IAsyncDisposable
    {

        #region Properties

        public String              Directory  { get; }
        public SMTPServerInstance  Instance   { get; }

        #endregion

        #region Constructor(s)

        private TestServer(String Directory, SMTPServerInstance Instance)
        {
            this.Directory  = Directory;
            this.Instance   = Instance;
        }

        #endregion


        #region (static) NewFolder() / Settings(Directory)

        public static String NewFolder()

            => System.IO.Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "SMTPServerCLITests", Guid.NewGuid().ToString("N"))).FullName;

        public static ServerSettings Settings(String Directory)

            => new() {
                   Hostname         = "mail.example.org",
                   LocalDomains     = [ "example.org" ],
                   ListenAddresses  = [ System.Net.IPAddress.Loopback ],
                   Port             = FreePort(),
                   SubmissionPort   = FreePort(),
                   ImplicitTlsPort  = FreePort(),
                   SSHEnabled       = false,
                   ConfigDirectory  = Path.Combine(Directory, "config"),
                   MailStoragePath  = Path.Combine(Directory, "mailstore"),
                   ConsoleLogLevel  = null,
                   Service          = Systemd.SystemdService.None
               };

        #endregion

        #region (static) Start(Configure = null, Directory = null, NameServer = null)

        /// <summary>
        /// A server, started.
        /// </summary>
        /// <param name="Configure">What is different about it.</param>
        /// <param name="Directory">Its folder; a new one when null.</param>
        /// <param name="NameServer">The port of the name server on the loopback it asks; the machine's name servers when null.</param>
        public static async Task<TestServer> Start(Action<ServerSettings>?  Configure   = null,
                                                   String?                  Directory   = null,
                                                   UInt16?                  NameServer  = null)
        {

            var directory  = Directory ?? NewFolder();
            var settings   = Settings(directory);

            Configure?.Invoke(settings);

            var server     = new TestServer(directory, new SMTPServerInstance(settings, new CLILogger(null)) {
                                                           AcmePollInterval = TimeSpan.FromMilliseconds(50)
                                                       });

            if (NameServer is UInt16 port)
                server.Instance.DNSClient.SetDNSServers([ new DNSServerConfig(IPv4Address.Localhost, IPPort.Parse(port)) ]);

            await server.Instance.Start();

            return server;

        }

        #endregion

        #region Type(Command)

        /// <summary>
        /// A command at the prompt, and what it answers.
        /// </summary>
        public async Task<String[]> Type(String Command)
        {
            using var cli = new SMTPCLI(Instance);
            return await cli.Execute(Command);
        }

        #endregion

        #region Connect(CancellationToken, From = null) / SignIn(User, Password, CancellationToken)

        /// <summary>
        /// A mail server at the MTA port, after EHLO.
        /// </summary>
        /// <param name="CancellationToken">When to give up.</param>
        /// <param name="From">The loopback address it comes from; 127.0.0.1 when null.</param>
        public async Task<Client> Connect(CancellationToken CancellationToken, System.Net.IPAddress? From = null)
        {

            var client = await Client.Open(Instance.Settings.Port, CancellationToken, From);
            await client.Say("EHLO client.test");

            return client;

        }

        /// <summary>
        /// A mail program at the submission port, inside TLS and signed in.
        /// </summary>
        public async Task<Client> SignIn(String             User,
                                         String             Password,
                                         CancellationToken  CancellationToken)
        {

            var client = await Client.Open(Instance.Settings.SubmissionPort, CancellationToken);

            await client.Say("EHLO client.test");
            Assert.That(await client.Say("STARTTLS"), Does.StartWith("220"));
            await client.StartTls();
            await client.Say("EHLO client.test");
            Assert.That(await client.Say("AUTH PLAIN " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"\0{User}\0{Password}"))),
                        Does.StartWith("235"));

            return client;

        }

        #endregion

        #region (static) FreePort()

        /// <summary>
        /// The ports handed out, each held by a UDP socket until this process ends.
        /// </summary>
        private static readonly List<Socket> heldPorts = [];

        /// <summary>
        /// A TCP port nothing listens on, which no other test gets: neither one
        /// of this run, nor one of another run on the same machine.
        /// </summary>
        /// <remarks>
        /// Between the search for a port and the start of the server the port is
        /// free, and somebody else can take it. So it is not one of those the
        /// operating system gives to outgoing connections and to whoever asks for
        /// port 0: they begin at 32768 under Linux and at 49152 under Windows.
        /// And a UDP socket stays at the same number, which is no obstacle to a
        /// TCP server, but to the next one that looks for a port here. The
        /// operating system closes it at the end of the process, however that
        /// comes about.
        /// </remarks>
        public static UInt16 FreePort()
        {

            for (var attempt = 0; attempt < 1000; attempt++)
            {

                var endPoint  = new IPEndPoint(System.Net.IPAddress.Loopback, Random.Shared.Next(20000, 32768));
                var held      = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp) { ExclusiveAddressUse = true };

                try
                {

                    held.Bind(endPoint);

                    using var listener = new TcpListener(endPoint) { ExclusiveAddressUse = true };
                    listener.Start();

                    lock (heldPorts)
                        heldPorts.Add(held);

                    return (UInt16) endPoint.Port;

                }
                catch (SocketException)
                {
                    // Somebody has it, or the operating system keeps it for itself.
                    held.Dispose();
                }

            }

            throw new InvalidOperationException("No free port between 20000 and 32767!");

        }

        #endregion

        #region DisposeAsync()

        public async ValueTask DisposeAsync()
        {

            await Instance.DisposeAsync();

            try { System.IO.Directory.Delete(Directory, true); } catch { }

        }

        #endregion


        #region Client

        /// <summary>
        /// One SMTP connection, spoken to line by line.
        /// </summary>
        public sealed class Client : IDisposable
        {

            private readonly TcpClient          tcp = new(AddressFamily.InterNetwork);
            private readonly CancellationToken  cancellationToken;
            private          Stream             stream  = Stream.Null;
            private          StreamReader       reader  = StreamReader.Null;

            private Client(CancellationToken CancellationToken)
            {
                this.cancellationToken = CancellationToken;
            }

            public static async Task<Client> Open(UInt16 Port, CancellationToken CancellationToken, System.Net.IPAddress? From = null)
            {

                var client = new Client(CancellationToken);

                if (From is not null)
                    client.tcp.Client.Bind(new IPEndPoint(From, 0));

                await client.tcp.ConnectAsync(System.Net.IPAddress.Loopback, Port, CancellationToken);
                client.stream = client.tcp.GetStream();
                client.reader = new StreamReader(client.stream, Encoding.ASCII);
                await client.Reply();

                return client;

            }

            /// <summary>
            /// The certificate the server presented.
            /// </summary>
            public System.Security.Cryptography.X509Certificates.X509Certificate2?  ServerCertificate { get; private set; }

            public async Task StartTls()
            {

                var tls = new SslStream(stream, false, (_, certificate, _, _) => {
                              ServerCertificate = certificate as System.Security.Cryptography.X509Certificates.X509Certificate2;
                              return true;
                          });

                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "mail.example.org" }, cancellationToken);

                stream = tls;
                reader = new StreamReader(tls, Encoding.ASCII);

            }

            public async Task<String> Say(String Text)
            {
                await stream.WriteAsync(Encoding.ASCII.GetBytes(Text + "\r\n"), cancellationToken);
                return await Reply();
            }

            /// <summary>
            /// One message: the first refusal, or the reply to its end of data.
            /// </summary>
            /// <param name="From">The envelope sender.</param>
            /// <param name="To">The recipient.</param>
            /// <param name="Headers">The header fields; From: is the envelope sender when null.</param>
            public async Task<String> Send(String From, String To, String? Headers = null)
            {

                foreach (var command in new[] { "RSET", $"MAIL FROM:<{From}>", $"RCPT TO:<{To}>" })
                    if (await Say(command) is var reply && !reply.StartsWith("250"))
                        return reply;

                Assert.That(await Say("DATA"), Does.StartWith("354"));

                return await Say($"{Headers ?? $"From: {From}"}\r\nTo: {To}\r\nSubject: Test\r\n\r\nA line.\r\n.");

            }

            private async Task<String> Reply()
            {

                var lines = new List<String>();

                do
                    lines.Add(await reader.ReadLineAsync(cancellationToken) ?? "(closed)");
                while (lines[^1].Length > 3 && lines[^1][3] == '-');

                return String.Join(" | ", lines);

            }

            public void Dispose()
                => tcp.Dispose();

        }

        #endregion

    }

}
