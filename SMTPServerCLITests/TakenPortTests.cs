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
using System.Diagnostics;
using System.Net.Sockets;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI.Tests
{

    /// <summary>
    /// A server whose port somebody else has does not start, and says why.
    /// </summary>
    [TestFixture]
    public class TakenPortTests
    {

        #region APortSomebodyHas_IsSaidToBeTaken()

        /// <summary>
        /// Somebody listens on every address, and the server is to listen on one.
        /// Windows calls that "access denied", which is not about privileges.
        /// </summary>
        [Test]
        [Platform(Exclude = "MacOsX", Reason = "There the two share the port.")]
        [CancelAfter(60_000)]
        public async Task APortSomebodyHas_IsSaidToBeTaken(CancellationToken CancellationToken)
        {

            var directory      = TestServer.NewFolder();
            var port           = TestServer.FreePort();
            using var somebody = new TcpListener(System.Net.IPAddress.Any, port);

            if (OperatingSystem.IsWindows())
                somebody.ExclusiveAddressUse = true;

            somebody.Start();

            using var program  = Process.Start(new ProcessStartInfo("dotnet", [
                                                   Path.Combine(AppContext.BaseDirectory, "SMTPServerCLI.dll"),
                                                   "--hostname",           "mail.example.org",
                                                   "--listen",             "127.0.0.1",
                                                   "--port",               port.ToString(),
                                                   "--submission-port",    TestServer.FreePort().ToString(),
                                                   "--implicit-tls-port",  TestServer.FreePort().ToString(),
                                                   "--no-ssh",
                                                   "--config",             Path.Combine(directory, "config"),
                                                   "--mailstore",          Path.Combine(directory, "mailstore")
                                               ]) {
                                                   RedirectStandardInput   = true,
                                                   RedirectStandardOutput  = true,
                                                   RedirectStandardError   = true
                                               })!;

            try
            {

                var output  = program.StandardOutput.ReadToEndAsync(CancellationToken);
                var errors  = program.StandardError. ReadToEndAsync(CancellationToken);

                await program.WaitForExitAsync(CancellationToken);

                // The text is wrapped to the width of the console.
                var failed  = String.Join(' ', (await errors).Split((Char[]?) null, StringSplitOptions.RemoveEmptyEntries));

                Assert.Multiple(() => {
                    Assert.That(program.ExitCode,  Is.EqualTo(1), failed);
                    Assert.That(failed,            Does.Contain(port.ToString()));
                    Assert.That(failed,            Does.Contain(OperatingSystem.IsWindows() ? "is taken" : "is in use already"));
                    Assert.That(failed,            Does.Not.Contain("privileges"));
                });

                await output;

            }
            finally
            {

                if (!program.HasExited)
                    program.Kill();

                try { Directory.Delete(directory, true); } catch { }

            }

        }

        #endregion

    }

}
