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
    /// smtpserver.json: read, refused where it makes no sense, written, and
    /// where it stands between the defaults and the switches.
    /// </summary>
    [TestFixture]
    public class ConfigurationFileTests
    {

        #region Data / SetUp / TearDown

        private String directory  = "";
        private String file       = "";

        [SetUp]
        public void SetUp()
        {
            directory  = TestServer.NewFolder();
            file       = Path.Combine(directory, ConfigurationFile.FileName);
        }

        [TearDown]
        public void TearDown()
        {
            try { Directory.Delete(directory, true); } catch { }
        }

        private (ServerSettings Settings, IReadOnlyList<String> Problems) Load(String JSON)
        {

            File.WriteAllText(file, JSON);

            var settings = new ServerSettings();

            return (settings, ConfigurationFile.Load(file, settings));

        }

        #endregion


        #region WhatTheFileSays_CountsBetweenTheDefaultsAndTheSwitches()

        [Test]
        public void WhatTheFileSays_CountsBetweenTheDefaultsAndTheSwitches()
        {

            File.WriteAllText(file, """
                                    {
                                      // as an administrator writes it
                                      "hostname":     "Mail.Example.org.",
                                      "localDomains": [ "example.org", "example.net" ],
                                      "listen":       { "port": 25, "submissionPort": 587 },
                                      "limits":       { "maxMessageSize": 1048576, },
                                      "outbound":     { "dane": true },
                                      "mailStore":    "mail",
                                    }
                                    """);

            var      settings   = new ServerSettings();
            String[] arguments  = [ "--config", directory, "--port", "2526" ];

            Assert.Multiple(() => {

                Assert.That(Program.LoadConfigurationFile(arguments, settings),  Is.Null);
                Assert.That(Program.Parse(arguments, settings),                  Is.Null);

                Assert.That(settings.Hostname,              Is.EqualTo("mail.example.org"));
                Assert.That(settings.LocalDomains,          Is.EqualTo(new[] { "example.org", "example.net" }));
                Assert.That(settings.Port,                  Is.EqualTo(2526),                                       "the switch is over the file");
                Assert.That(settings.SubmissionPort,        Is.EqualTo(587),                                        "the file is over the default");
                Assert.That(settings.ImplicitTlsPort,       Is.EqualTo(Configuration.ImplicitTlsPort));
                Assert.That(settings.MaxMessageSize,        Is.EqualTo(1048576));
                Assert.That(settings.EnableDane,            Is.True);
                Assert.That(settings.DkimDomain,            Is.EqualTo("example.org"));
                Assert.That(settings.MailStoragePath,       Is.EqualTo(Path.Combine(directory, "mail")),            "relative to the file");
                Assert.That(settings.ConfigurationFilePath, Is.EqualTo(file));

            });

        }

        #endregion

        #region AFileThatMakesNoSense_EndsTheStart(...)

        /// <summary>
        /// Nothing is ignored: each is named, with what would be right.
        /// </summary>
        [TestCase("""{ "limits": { "maxMesageSize": 1 } }""",                       "no setting \"limits.maxMesageSize\"")]
        [TestCase("""{ "dane": true }""",                                           "no setting \"dane\"")]
        [TestCase("""{ "requireAuthForRelay": false }""",                           "no setting \"requireAuthForRelay\"")]
        [TestCase("""{ "limits": 5 }""",                                            "\"limits\" wants an object")]
        [TestCase("""{ "limits": { "maxRecipients": "many" } }""",                  "\"limits.maxRecipients\" wants a number from 1")]
        [TestCase("""{ "limits": { "maxRecipients": 0 } }""",                       "\"limits.maxRecipients\" wants a number from 1")]
        [TestCase("""{ "limits": { "maxMessageSize": 1000 } }""",                   "wants a number from 65536")]
        [TestCase("""{ "listen": { "port": 65536 } }""",                            "\"listen.port\" wants a number from 1 to 65535")]
        [TestCase("""{ "listen": { "addresses": [ "1" ] } }""",                     "'1' is no IP address")]
        [TestCase("""{ "listen": { "addresses": [] } }""",                          "names no address")]
        [TestCase("""{ "outbound": { "dane": "yes" } }""",                          "wants true or false")]
        [TestCase("""{ "localDomains": "example.org" }""",                          "wants a list")]
        [TestCase("""{ "reports": { "dmarcAddress": "reports" } }""",               "wants an address")]
        [TestCase("""{ "dkim": { "selector": "../key" } }""",                       "wants a selector")]
        [TestCase("""{ "tls": { "certificate": "nowhere.pfx" } }""",                "there is no file")]
        [TestCase("""{ "blocklists": { "zones": "zen.example.org" } }""",         "wants a list")]
        [TestCase("""{ "blocklists": { "zones": [ "https://example.org/list" ] } }""",  "which 'https://example.org/list' is not")]
        [TestCase("""{ "blocklists": { "zones": [ "192.0.2.1" ] } }""",           "which '192.0.2.1' is not")]
        [TestCase("""{ "blocklists": { "action": "refuse" } }""",                 "wants mark or reject")]
        [TestCase("""{ "blocklists": { "timeoutSeconds": 0 } }""",                "wants a number from 1 to 60")]
        [TestCase("""{ "logLevel": "loud" }""",                                     "wants one of")]
        [TestCase("""{ "hostname": "a.example", "hostname": "b.example" }""",       "hostname",                            TestName = "The same setting twice")]
        [TestCase("""{ "hostname": """,                                             ConfigurationFile.FileName,            TestName = "Half a file")]
        [TestCase("""[ ]""",                                                        "no JSON object")]
        public void AFileThatMakesNoSense_EndsTheStart(String JSON, String Problem)
        {

            var (_, problems) = Load(JSON);

            Assert.Multiple(() => {
                Assert.That(problems,  Has.Count.EqualTo(1));
                Assert.That(problems,  Has.Some.Contains(Problem));
                Assert.That(Program.LoadConfigurationFile([ "--config-file", file ], new ServerSettings()),  Is.EqualTo(2));
            });

        }

        #endregion

        #region AFileNamedHasToBeThere_AndNeverStandsInTheWayOfHelp()

        [Test]
        public void AFileNamedHasToBeThere_AndNeverStandsInTheWayOfHelp()
        {

            var missing = Path.Combine(directory, "other.json");

            Assert.Multiple(() => {
                Assert.That(Program.LoadConfigurationFile([ "--config-file", missing ],            new ServerSettings()),  Is.EqualTo(2));
                Assert.That(Program.LoadConfigurationFile([ "--config",      directory ],          new ServerSettings()),  Is.Null, "none in the folder is no mistake");
                Assert.That(Program.LoadConfigurationFile([ "--config-file", missing, "--help" ],  new ServerSettings()),  Is.Null);
                Assert.That(Program.Parse                ([ "--config-file" ],                     new ServerSettings()),  Is.EqualTo(2));
            });

        }

        #endregion

        #region AFreshlyWrittenFile_ChangesNothing()

        /// <summary>
        /// Without switches everything in it is commented out, and it is read
        /// without complaint: a default is not held on to by accident.
        /// </summary>
        [Test]
        public void AFreshlyWrittenFile_ChangesNothing()
        {

            var written               = ConfigurationFile.Write(new ServerSettings()).ToArray();
            var (settings, problems)  = Load(String.Join("\n", written));

            Assert.Multiple(() => {
                Assert.That(problems,  Is.Empty);
                Assert.That(written.Where(line => line.Contains("\": ") && !line.TrimStart().StartsWith("//") && !line.EndsWith('{')), Is.Empty);
                Assert.That(ConfigurationFile.Write(settings),  Is.EqualTo(written));
                foreach (var entry in ConfigurationFile.Entries)
                    Assert.That(written, Has.Some.Contains($"// \"{entry.Key.Split('.')[^1]}\": "), entry.Key);
                Assert.That(written.Where(line => line.Length > Usage.Width && !line.Contains("\": ")), Is.Empty, "80 columns");
            });

        }

        #endregion

        #region AFileTheShellJustMade_IsNoMistakeWhileOneIsWritten()

        /// <summary>
        /// "--write-config > config/smtpserver.json" opens the file, empty, and then
        /// starts the server, which looks for its settings there. Without
        /// --write-config, an empty file is one that says nothing sensible.
        /// </summary>
        [Test]
        public void AFileTheShellJustMade_IsNoMistakeWhileOneIsWritten()
        {

            using var shell = new FileStream(file, FileMode.Create, FileAccess.Write, FileShare.ReadWrite);

            Assert.Multiple(() => {
                Assert.That(Program.LoadConfigurationFile([ "--config", directory, "--write-config" ],  new ServerSettings()),  Is.Null);
                Assert.That(Program.LoadConfigurationFile([ "--config", directory ],                    new ServerSettings()),  Is.EqualTo(2));
            });

        }

        #endregion

        #region EverySetting_IsWrittenAndReadBack()

        /// <summary>
        /// Every setting away from its default, written, and read again: what
        /// one of the two forgot, or took for another, shows here.
        /// </summary>
        [Test]
        public void EverySetting_IsWrittenAndReadBack()
        {

            var certificate = Path.Combine(directory, "other.pfx");
            File.WriteAllText(certificate, "");

            var number    = 70_000;
            var changed   = new ServerSettings();
            var defaults  = new ServerSettings();

            foreach (var entry in ConfigurationFile.Entries)
            {

                Object value = entry.Key switch {
                    "tls.certificate"                      => certificate,
                    "listen.addresses"                     => new[] { "127.0.0.1", "::1" },
                    "localDomains"                         => new[] { "example.org" },
                    "blocklists.zones"                     => new[] { "zen.example.org", "bl.example.net" },
                    "blocklists.action"                    => "reject",
                    "acme.directory"                       => ACMEService.LetsEncryptStaging,
                    "acme.names"                           => new[] { "mail.example.org" },
                    "acme.contact"                         => "hostmaster@example.org",
                    "logLevel"                             => "debug",
                    "mailStore"                            => Path.Combine(directory, "elsewhere"),
                    "reports.dmarcAddress"                 => "dmarc@example.org",
                    "reports.tlsAddress"                   => "tls@example.org",
                    "limits.maxMessageSize"                => ++number,
                    _ => entry.Get(defaults) switch {
                             Boolean flag    => !flag,
                             Int32   count   => count + 1,
                             UInt16  port    => port  + 1,
                             _               => $"{entry.Key.Replace('.', '-').ToLowerInvariant()}"
                         }
                };

                using var json = System.Text.Json.JsonSerializer.SerializeToDocument(value);

                Assert.That(entry.Set(changed, json.RootElement, directory), Is.Null, entry.Key);

            }

            var (read, problems) = Load(String.Join("\n", ConfigurationFile.Write(changed)));

            Assert.Multiple(() => {

                Assert.That(problems, Is.Empty);

                foreach (var entry in ConfigurationFile.Entries)
                {

                    String Said(ServerSettings Of) => System.Text.Json.JsonSerializer.Serialize(entry.Get(Of));

                    Assert.That(Said(changed),  Is.Not.EqualTo(Said(defaults)),  $"{entry.Key} was not changed");
                    Assert.That(Said(read),     Is.EqualTo    (Said(changed)),   entry.Key);

                }

                Assert.That(read.ConfigurationFileHasSecrets, Is.True);

            });

        }

        #endregion

        #region TheLimitsAreTheServers()

        /// <summary>
        /// What the file says is what the server does: the size it names in EHLO,
        /// and the recipient it refuses.
        /// </summary>
        [Test]
        [CancelAfter(30_000)]
        public async Task TheLimitsAreTheServers(CancellationToken CancellationToken)
        {

            File.WriteAllText(file, """{ "limits": { "maxMessageSize": 77777, "maxRecipients": 1 } }""");

            await using var server = await TestServer.Start(settings => Assert.That(ConfigurationFile.Load(file, settings), Is.Empty));
            using var client       = await server.Connect(CancellationToken);

            var ehlo = await client.Say("EHLO client.test");
            await client.Say("MAIL FROM:<alice@client.test>");

            var first   = await client.Say("RCPT TO:<admin@example.org>");
            var second  = await client.Say("RCPT TO:<postmaster@example.org>");

            Assert.Multiple(() => {
                Assert.That(ehlo,    Does.Contain("SIZE 77777"));
                Assert.That(first,   Does.StartWith("250"));
                Assert.That(second,  Does.StartWith("452"));
            });

        }

        #endregion

        #region TheServiceUnit_HandsTheFileOverAsACredential()

        /// <summary>
        /// The file can stay root's alone, 0600: systemd gives the service a copy.
        /// What it says relative to itself is absolute in the unit.
        /// </summary>
        [Test]
        public void TheServiceUnit_HandsTheFileOverAsACredential()
        {

            var certificate = Path.Combine(directory, "mail.pfx");
            File.WriteAllText(certificate, "");
            File.WriteAllText(file, """{ "tls": { "certificate": "mail.pfx" }, "mailStore": "mail", "listen": { "port": 25 } }""");

            var settings = new ServerSettings();
            Assert.That(ConfigurationFile.Load(file, settings), Is.Empty);

            var unit   = Systemd.SystemdUnit.Service(settings, [ "--config-file", file, "--no-ssh" ], [ "/opt/smtp/SMTPServerCLI" ]).ToArray();
            var start  = unit.Single(line => line.StartsWith("ExecStart="));

            Assert.Multiple(() => {
                Assert.That(unit,   Does.Contain($"LoadCredential={ConfigurationFile.FileName}:{file}"));
                Assert.That(start,  Does.EndWith($" --config-file %d/{ConfigurationFile.FileName}"));
                Assert.That(start,  Does.Not.Contain(Systemd.SystemdUnit.Quote(file)));
                Assert.That(start,  Does.Contain(Systemd.SystemdUnit.Quote(certificate)));
                Assert.That(start,  Does.Contain(Systemd.SystemdUnit.Quote(Path.Combine(directory, "mail"))));
                Assert.That(start,  Does.Contain("--no-ssh"));
                Assert.That(unit,   Does.Contain("AmbientCapabilities=CAP_NET_BIND_SERVICE"), "port 25, as the file says");
            });

        }

        #endregion

    }

}
