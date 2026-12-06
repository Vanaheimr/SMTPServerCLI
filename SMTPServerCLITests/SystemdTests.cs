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

using org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI.Systemd;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI.Tests
{

    /// <summary>
    /// Under systemd: the sockets a .socket unit hands over, taken by their
    /// ports, and the units --systemd-unit and --systemd-socket write.
    /// </summary>
    [TestFixture]
    public class SystemdTests
    {

        private String        directory  = "";
        private List<Socket>  sockets    = [];

        [SetUp]
        public void SetUp()
        {
            directory  = Path.Combine(Path.GetTempPath(), "SMTPServerCLITests", Guid.NewGuid().ToString("N"));
            sockets    = [];
        }

        [TearDown]
        public void TearDown()
        {
            foreach (var socket in sockets)
                socket.Dispose();
            try { Directory.Delete(directory, true); } catch { }
        }

        /// <summary>A socket as systemd binds it: listening, on the loopback, on a port the system chose.</summary>
        private Socket Listening(SocketType Type = SocketType.Stream)
        {

            var socket = new Socket(AddressFamily.InterNetwork, Type, Type == SocketType.Stream ? ProtocolType.Tcp : ProtocolType.Udp);
            socket.Bind(new IPEndPoint(System.Net.IPAddress.Loopback, 0));

            if (Type == SocketType.Stream)
                socket.Listen();

            sockets.Add(socket);
            return socket;

        }

        private static Func<String, String?> Environment(params (String Name, String Value)[] Variables)

            => name => Variables.FirstOrDefault(variable => variable.Name == name).Value;


        #region The sockets handed over

        [Test]
        public void WithoutTheVariablesNothingWasHandedOver()

            => Assert.That(SystemdSockets.Of(Environment(), 4711).All, Is.Empty);

        /// <summary>
        /// LISTEN_PID names the process the sockets are for: a child, which
        /// inherits the variables, takes nothing.
        /// </summary>
        [Test]
        public void SocketsForAnotherProcessAreNotTaken()
        {

            var opened = 0;

            var handedOver = SystemdSockets.Of(Environment(("LISTEN_PID", "1000"), ("LISTEN_FDS", "1")), 4711,
                                               descriptor => { opened++; return Listening(); });

            Assert.That(handedOver.All,  Is.Empty);
            Assert.That(opened,          Is.Zero);

        }

        /// <summary>
        /// Descriptors from 3 up, named by LISTEN_FDNAMES; each taken by the
        /// port it is bound to, and what no port took is said.
        /// </summary>
        [Test]
        public void EachSocketGoesToItsPort()
        {

            var mta         = Listening();
            var submission  = Listening();
            var opened      = new List<Int32>();

            var handedOver  = SystemdSockets.Of(Environment(("LISTEN_PID", "4711"), ("LISTEN_FDS", "2"), ("LISTEN_FDNAMES", "smtp:submission")), 4711,
                                                descriptor => { opened.Add(descriptor); return descriptor == 3 ? mta : submission; });

            var mtaPort     = (UInt16) ((IPEndPoint) mta.LocalEndPoint!).Port;

            Assert.Multiple(() => {
                Assert.That(opened,                                         Is.EqualTo(new[] { 3, 4 }));
                Assert.That(handedOver.All.Select(socket => socket.Name),   Is.EqualTo(new[] { "smtp", "submission" }));
                Assert.That(handedOver.For(mtaPort),                        Is.EqualTo(new[] { mta }));
                Assert.That(handedOver.For(1),                              Is.Empty);
                Assert.That(handedOver.Untaken.Select(socket => socket.Socket), Is.EqualTo(new[] { submission }));
                Assert.That(handedOver.Problems,                            Is.Empty);
            });

        }

        /// <summary>
        /// Read from the process's own environment, the variables are gone
        /// afterwards - and the names were read before they went.
        /// </summary>
        [Test]
        [NonParallelizable]
        public void TheVariablesAreForgottenOnceRead()
        {

            var socket = Listening();

            System.Environment.SetEnvironmentVariable("LISTEN_PID",     System.Environment.ProcessId.ToString());
            System.Environment.SetEnvironmentVariable("LISTEN_FDS",     "1");
            System.Environment.SetEnvironmentVariable("LISTEN_FDNAMES", "smtp");

            try
            {

                var handedOver = SystemdSockets.Of(System.Environment.GetEnvironmentVariable, System.Environment.ProcessId,
                                                   descriptor => socket, ForgetTheVariables: true);

                Assert.Multiple(() => {
                    Assert.That(handedOver.All.Select(handed => handed.Name),          Is.EqualTo(new[] { "smtp" }));
                    Assert.That(System.Environment.GetEnvironmentVariable("LISTEN_PID"),     Is.Null);
                    Assert.That(System.Environment.GetEnvironmentVariable("LISTEN_FDS"),     Is.Null);
                    Assert.That(System.Environment.GetEnvironmentVariable("LISTEN_FDNAMES"), Is.Null);
                });

            }
            finally
            {
                System.Environment.SetEnvironmentVariable("LISTEN_PID",     null);
                System.Environment.SetEnvironmentVariable("LISTEN_FDS",     null);
                System.Environment.SetEnvironmentVariable("LISTEN_FDNAMES", null);
            }

        }

        /// <summary>
        /// A datagram socket is nothing to accept on - a problem, said - and
        /// names that do not match the count are no names.
        /// </summary>
        [Test]
        public void WhatIsNoTCPSocketIsAProblem()
        {

            var stream      = Listening();
            var datagram    = Listening(SocketType.Dgram);

            var handedOver  = SystemdSockets.Of(Environment(("LISTEN_PID", "4711"), ("LISTEN_FDS", "2"), ("LISTEN_FDNAMES", "only-one")), 4711,
                                                descriptor => descriptor == 3 ? stream : datagram);

            Assert.That(handedOver.All.Select(socket => socket.Name),  Is.EqualTo(new[] { "unknown" }));
            Assert.That(handedOver.Problems,                           Has.Count.EqualTo(1));
            Assert.That(handedOver.Problems[0],                        Does.Contain("descriptor 4").And.Contain("no TCP socket"));

        }

        /// <summary>
        /// A server handed sockets for its MTA and submission ports accepts on
        /// them, binds neither port itself, and says where its ports came from.
        /// </summary>
        [Test]
        [CancelAfter(30_000)]
        public async Task TheServerAcceptsOnTheSocketsSystemdHandedOver(CancellationToken CancellationToken)
        {

            var mta         = Listening();
            var submission  = Listening();
            var mtaAt       = (IPEndPoint) mta.LocalEndPoint!;

            var settings = new ServerSettings {
                               Hostname           = "mail.example.org",
                               Port               = (UInt16) mtaAt.Port,
                               SubmissionPort     = (UInt16) ((IPEndPoint) submission.LocalEndPoint!).Port,
                               ImplicitTlsPort    = 0,
                               SSHEnabled         = false,
                               HandedOverSockets  = new SystemdSockets([ new HandedOverSocket("smtp",       mta),
                                                                         new HandedOverSocket("submission", submission) ]),
                               ConfigDirectory    = Path.Combine(directory, "config"),
                               MailStoragePath    = Path.Combine(directory, "mailstore"),
                               ConsoleLogLevel    = null
                           };

            await using (var server = new SMTPServerInstance(settings, new CLILogger(null)))
            {

                await server.Start();

                Assert.Multiple(() => {
                    Assert.That(server.MtaEndPoints,                Is.EqualTo(new[] { mtaAt }));
                    Assert.That(server.HandedOverPorts,             Is.EquivalentTo(new[] { settings.Port, settings.SubmissionPort }));
                    Assert.That(server.Listeners().First().Value,   Does.Contain("handed over by systemd"));
                });

                using var tcp = new TcpClient();
                await tcp.ConnectAsync(mtaAt, CancellationToken);

                Assert.That(await new StreamReader(tcp.GetStream(), Encoding.ASCII).ReadLineAsync(CancellationToken),
                            Does.StartWith("220 mail.example.org"));

            }

            Assert.That(mta.IsBound, Is.True, "the socket is systemd's, and stays open after the server");

        }

        #endregion

        #region The first start's password

        [TestCase(true,  "abc123", "/var/lib/smtpservercli",                       true,  "/var/lib/smtpservercli")]
        [TestCase(true,  "abc123", "/var/lib/smtpservercli:/var/lib/other",        true,  "/var/lib/smtpservercli")]
        [TestCase(true,  "abc123", null,                                           true,  null)]
        [TestCase(true,  null,     "/var/lib/smtpservercli",                       false, null)]
        [TestCase(false, "abc123", "/var/lib/smtpservercli",                       false, null)]
        public void AServiceIsWhatSystemdStarted(Boolean OnLinux, String? InvocationId, String? StateDirectory, Boolean IsService, String? Expected)
        {

            var service = SystemdService.Of(name => name switch {
                                                        "INVOCATION_ID"    => InvocationId,
                                                        "STATE_DIRECTORY"  => StateDirectory,
                                                        _                  => null
                                                    },
                                            OnLinux);

            Assert.Multiple(() => {
                Assert.That(service.IsService,       Is.EqualTo(IsService));
                Assert.That(service.StateDirectory,  Is.EqualTo(Expected));
            });

        }

        #region Type=notify

        [TestCase("/run/systemd/notify",  "/run/systemd/notify")]
        [TestCase("@/org/systemd/notify", "@/org/systemd/notify")]
        [TestCase("vsock:2:1234",         null)]
        [TestCase("relative/notify",      null)]
        [TestCase(null,                   null)]
        public void TheNotifySocketIsAPathOrAnAbstractName(String? NotifySocket, String? Expected)
        {

            var service = SystemdService.Of(name => name switch {
                                                        "INVOCATION_ID"  => "abc123",
                                                        "NOTIFY_SOCKET"  => NotifySocket,
                                                        _                => null
                                                    },
                                            true);

            Assert.That(service.NotifySocket, Is.EqualTo(Expected));

        }

        [Test]
        public void WithoutASocketNothingIsTold()
        {
            Assert.Multiple(() => {
                Assert.That(SystemdService.None.Notify("READY=1"),                                    Is.False);
                Assert.That(new SystemdService(true, null, null).Notify("READY=1"),                   Is.False);
                Assert.That(new SystemdService(true, null, "/no/such/notify/socket").Notify("READY=1"), Is.False, "a socket that is gone is no error");
            });
        }

        /// <summary>
        /// With Type=notify, systemd takes the service for started once it says
        /// READY=1 - after its ports are bound - and for stopping once it says
        /// STOPPING=1, rather than for crashed.
        /// </summary>
        [Test]
        [CancelAfter(60_000)]
        public async Task TheServerSaysItIsReady_OnceItsPortsAreBound_AndThatItStops(CancellationToken CancellationToken)
        {

            // Windows has AF_UNIX for streams alone; systemd is Linux's.
            Assume.That(OperatingSystem.IsWindows(), Is.False);

            var path = Path.Combine(directory, "notify");

            Directory.CreateDirectory(directory);

            using var systemd = new Socket(AddressFamily.Unix, SocketType.Dgram, ProtocolType.Unspecified);
            systemd.Bind(new UnixDomainSocketEndPoint(path));

            var told   = new List<String>();
            var buffer = new Byte[4096];

            async Task<String> Heard()
                => Encoding.UTF8.GetString(buffer, 0, await systemd.ReceiveAsync(buffer, SocketFlags.None, CancellationToken));

            var server = await FirstStartUnder(new SystemdService(true, Directory.CreateDirectory(Path.Combine(directory, "state")).FullName, path));

            var ready  = await Heard();
            var port   = server.MtaEndPoints.First().Port;

            // Ready means: the MTA port answers.
            using (var client = new TcpClient())
                await client.ConnectAsync(System.Net.IPAddress.Loopback, port, CancellationToken);

            await server.DisposeAsync();

            var stopping = await Heard();

            Assert.Multiple(() => {
                Assert.That(ready.Split('\n'),     Does.Contain("READY=1"));
                Assert.That(ready,                 Does.Contain("STATUS=Accepting mail on port"));
                Assert.That(stopping,              Is.EqualTo("STOPPING=1\n"));
            });

        }

        #endregion

        private async Task<SMTPServerInstance> FirstStartUnder(SystemdService Service)
        {

            var server = new SMTPServerInstance(new ServerSettings {
                                                    Hostname         = "mail.example.org",
                                                    Port             = 0,
                                                    SubmissionPort   = 0,
                                                    ImplicitTlsPort  = 0,
                                                    SSHEnabled       = false,
                                                    Service          = Service,
                                                    ConfigDirectory  = Path.Combine(directory, "config"),
                                                    MailStoragePath  = Path.Combine(directory, "mailstore"),
                                                    ConsoleLogLevel  = null
                                                },
                                                new CLILogger(null));

            await server.Start();

            return server;

        }

        /// <summary>
        /// Under systemd the banner goes into the journal, which the groups adm
        /// and systemd-journal read and which is kept for months: the password a
        /// first start made up goes into first-start.txt of the state directory,
        /// for the service alone - and the banner says where.
        /// </summary>
        [Test]
        public async Task UnderSystemd_TheFirstPasswordGoesIntoAFile_NotIntoTheJournal()
        {

            var state = Directory.CreateDirectory(Path.Combine(directory, "state")).FullName;

            await using var server = await FirstStartUnder(new SystemdService(true, state));

            var password  = server.FirstAccountPassword!;
            var file      = Path.Combine(state, FirstStartFile.Name);
            var banner    = Banner.Lines(server);

            Assert.Multiple(() => {

                Assert.That(password,                    Is.Not.Null);
                Assert.That(server.FirstStartFile,       Is.EqualTo(file));
                Assert.That(File.ReadAllText(file),      Does.Contain($"password  {password}").And.Contain("user      admin"));
                Assert.That(banner,                      Has.None.Contains(password), "the password went into the journal");
                Assert.That(banner,                      Has.Some.Contains("sudo cat"));
                // The path on a line of its own where it is long, as a temporary one is.
                Assert.That(banner,                      Has.Some.Contains(file));

                if (!OperatingSystem.IsWindows())
                    Assert.That(File.GetUnixFileMode(file), Is.EqualTo(UnixFileMode.UserRead | UnixFileMode.UserWrite));

            });

        }

        /// <summary>
        /// Where the file cannot be written, the password is shown nowhere - and
        /// the banner says how to give the account one.
        /// </summary>
        [Test]
        public async Task UnderSystemd_AFileThatCannotBeWritten_LeavesThePasswordUnshown()
        {

            await using var server = await FirstStartUnder(new SystemdService(true, Path.Combine(directory, "no", "such", "directory")));

            var banner = Banner.Lines(server);

            Assert.Multiple(() => {
                Assert.That(server.FirstStartFile,         Is.Null);
                Assert.That(server.FirstStartFileProblem,  Does.Contain(FirstStartFile.Name));
                Assert.That(banner,                        Has.None.Contains(server.FirstAccountPassword!));
                Assert.That(banner,                        Has.Some.Contains("user passwd admin"));
            });

        }

        /// <summary>
        /// At a terminal, the banner shows the password - once - and writes no file.
        /// </summary>
        [Test]
        public async Task AtATerminal_TheBannerShowsTheFirstPassword()
        {

            await using var server = await FirstStartUnder(SystemdService.None);

            Assert.Multiple(() => {
                Assert.That(server.FirstStartFile,  Is.Null);
                Assert.That(Banner.Lines(server),   Has.Some.Contains($"password '{server.FirstAccountPassword}'"));
                Assert.That(Directory.EnumerateFiles(directory, FirstStartFile.Name, SearchOption.AllDirectories), Is.Empty);
            });

        }

        #endregion

        #region The units

        private static List<String> Unit(params String[] Arguments)
        {

            var output   = Console.Out;
            var written  = new StringWriter();

            try
            {
                Console.SetOut(written);
                Assert.That(Program.Parse(Arguments, new ServerSettings()), Is.EqualTo(0));
            }
            finally
            {
                Console.SetOut(output);
            }

            return [.. written.ToString().Split('\n').Select(line => line.TrimEnd('\r'))];

        }

        /// <summary>
        /// The service starts the program with every other switch, in the state
        /// directory - and with the capability only where a port needs it.
        /// </summary>
        [Test]
        public void TheServiceUnitStartsTheServerWithTheSameSwitches()
        {

            var unit       = Unit("--hostname", "mail.example.org", "--port", "25", "--systemd-unit", "--submission-port", "587",
                                  "--authorize-ssh-key", "admin=/etc/smtpservercli/admin key.pub");
            var execStart  = unit.Single(line => line.StartsWith("ExecStart="));

            Assert.Multiple(() => {
                Assert.That(execStart,  Does.EndWith(" --hostname mail.example.org --port 25 --submission-port 587 " +
                                                     "--authorize-ssh-key \"admin=/etc/smtpservercli/admin key.pub\" " +
                                                     "--config /var/lib/smtpservercli/config --mailstore /var/lib/smtpservercli/mailstore"));
                Assert.That(execStart,  Does.Not.Contain("--systemd-unit"));
                Assert.That(unit,       Does.Contain("StateDirectory=smtpservercli"));
                Assert.That(unit,       Does.Contain("DynamicUser=yes"));
                Assert.That(unit,       Does.Contain("AmbientCapabilities=CAP_NET_BIND_SERVICE"));
                Assert.That(unit,       Does.Contain("Type=notify"));
                // .NET reads the network interfaces over netlink: without it, the server dies at its start.
                Assert.That(unit.Single(line => line.StartsWith("RestrictAddressFamilies=")).Split('=')[1].Split(' '),
                            Does.Contain("AF_NETLINK"));
            });

            Assert.That(Unit("--systemd-unit"), Does.Not.Contain("AmbientCapabilities=CAP_NET_BIND_SERVICE"), "2525 and the others need none");

        }

        /// <summary>
        /// A ListenStream= for each SMTP port on each address, IPv6 in
        /// brackets, and every address in its own family.
        /// </summary>
        [Test]
        public void TheSocketUnitBindsEachPortOnEachAddress()
        {

            var listens = Unit("--port", "25", "--submission-port", "587", "--implicit-tls-port", "465", "--listen", "any", "--systemd-socket").
                              Where(line => line.StartsWith("ListenStream=")).
                              ToArray();

            Assert.That(listens, Is.EqualTo(new[] {
                "ListenStream=0.0.0.0:25",  "ListenStream=[::]:25",
                "ListenStream=0.0.0.0:587", "ListenStream=[::]:587",
                "ListenStream=0.0.0.0:465", "ListenStream=[::]:465"
            }));

            Assert.That(Unit("--systemd-socket"), Does.Contain("BindIPv6Only=ipv6-only"));

        }

        [Test]
        public void ASwitchThatMakesNoSenseWritesNoUnit()
        {

            var error = Console.Error;

            try
            {
                Console.SetError(TextWriter.Null);
                Assert.That(Program.Parse([ "--systemd-unit", "--port", "nope" ], new ServerSettings()), Is.EqualTo(2));
            }
            finally
            {
                Console.SetError(error);
            }

        }

        [TestCase("--port",                  "--port")]
        [TestCase("/opt/smtp/SMTPServerCLI", "/opt/smtp/SMTPServerCLI")]
        [TestCase("a b",                     "\"a b\"")]
        [TestCase("50%",                     "\"50%%\"")]
        [TestCase("$HOME",                   "\"$$HOME\"")]
        [TestCase("say \"hi\"",              "\"say \\\"hi\\\"\"")]
        [TestCase("",                        "\"\"")]
        public void AWordIsQuotedAsSystemdReadsIt(String Word, String Quoted)

            => Assert.That(SystemdUnit.Quote(Word), Is.EqualTo(Quoted));

        #endregion

    }

}
