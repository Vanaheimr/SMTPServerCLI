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

using System.Diagnostics;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI.Tests
{

    /// <summary>
    /// The program itself, in a process of its own, told to stop. Not under
    /// Windows, where nobody can send another process one of these signals.
    /// </summary>
    [TestFixture]
    [Platform(Exclude = "Win")]
    public class StopRequestTests
    {

        #region AStopDuringTheStart_EndsItWithZero(Signal)

        /// <summary>
        /// The signal comes when the first folder is there, while the keys are
        /// still being made and long before a port is open.
        /// </summary>
        [TestCase("TERM")]
        [TestCase("INT")]
        [CancelAfter(60_000)]
        public async Task AStopDuringTheStart_EndsItWithZero(String Signal, CancellationToken CancellationToken)
        {

            var directory  = TestServer.NewFolder();
            var config     = Path.Combine(directory, "config");

            using var program = Process.Start(new ProcessStartInfo("dotnet", [
                                                  Path.Combine(AppContext.BaseDirectory, "SMTPServerCLI.dll"),
                                                  "--hostname",           "mail.example.org",
                                                  "--port",               TestServer.FreePort().ToString(),
                                                  "--submission-port",    TestServer.FreePort().ToString(),
                                                  "--implicit-tls-port",  TestServer.FreePort().ToString(),
                                                  "--no-ssh",
                                                  "--config",             config,
                                                  "--mailstore",          Path.Combine(directory, "mailstore")
                                              ]) {
                                                  RedirectStandardInput   = true,
                                                  RedirectStandardOutput  = true,
                                                  RedirectStandardError   = true
                                              })!;

            try
            {

                var output = program.StandardOutput.ReadToEndAsync(CancellationToken);
                var errors = program.StandardError. ReadToEndAsync(CancellationToken);

                while (!Directory.Exists(config) && !program.HasExited)
                    await Task.Delay(5, CancellationToken);

                // The shell's own "kill": a bare Debian has no other.
                using (var kill = Process.Start("sh", [ "-c", $"kill -{Signal} {program.Id}" ]))
                    await kill.WaitForExitAsync(CancellationToken);

                await program.WaitForExitAsync(CancellationToken);

                var said   = await output;
                var failed = await errors;

                Assert.Multiple(() => {
                    Assert.That(program.ExitCode,  Is.Zero, failed);
                    Assert.That(said,              Does.Contain("Shutdown requested"));
                });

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
