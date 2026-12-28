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

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI.Tests
{

    /// <summary>
    /// What holds a secret is its owner's alone. The modes are Unix's: under
    /// Windows a file inherits the access list of its folder.
    /// </summary>
    [TestFixture]
    [Platform(Exclude = "Win")]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public class PrivateFilesTests
    {

        #region SecretsAreTheOwnersAlone_AndOnesLeftOpenAreClosed()

        /// <summary>
        /// 0600 after the first start - without the umask, which only the program
        /// sets - and again after a start that finds them open. A folder that was
        /// there is left as it is.
        /// </summary>
        [Test]
        public async Task SecretsAreTheOwnersAlone_AndOnesLeftOpenAreClosed()
        {

            var directory = TestServer.NewFolder();
            var settings  = TestServer.Settings(directory);

            String[] secrets = [ Path.Combine(settings.ConfigDirectory, "server.pfx"),
                                 Path.Combine(settings.ConfigDirectory, "dkim_default.private.pem"),
                                 settings.UsersFilePath ];

            const UnixFileMode open = PrivateFiles.FileMode | UnixFileMode.GroupRead | UnixFileMode.OtherRead;

            try
            {

                await using (var first = new SMTPServerInstance(settings, new CLILogger(null)))
                    await first.Start();

                Assert.Multiple(() => {
                    foreach (var secret in secrets)
                        Assert.That(File.GetUnixFileMode(secret), Is.EqualTo(PrivateFiles.FileMode), secret);
                    Assert.That(File.GetUnixFileMode(settings.ConfigDirectory), Is.EqualTo(PrivateFiles.DirectoryMode));
                    Assert.That(File.GetUnixFileMode(settings.MailStoragePath), Is.EqualTo(PrivateFiles.DirectoryMode));
                });

                foreach (var secret in secrets)
                    File.SetUnixFileMode(secret, open);

                var folder = PrivateFiles.DirectoryMode | UnixFileMode.GroupRead | UnixFileMode.GroupExecute;
                File.SetUnixFileMode(settings.MailStoragePath, folder);

                await using (var second = new SMTPServerInstance(settings, new CLILogger(null)))
                    await second.Start();

                Assert.Multiple(() => {
                    foreach (var secret in secrets)
                        Assert.That(File.GetUnixFileMode(secret), Is.EqualTo(PrivateFiles.FileMode), secret);
                    Assert.That(File.GetUnixFileMode(settings.MailStoragePath), Is.EqualTo(folder), "somebody's on purpose, perhaps");
                });

            }
            finally
            {
                Directory.Delete(directory, true);
            }

        }

        #endregion

    }

}
