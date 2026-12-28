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
    /// Who takes mail at the local domains: accounts by their name, whoever an
    /// alias names, the postmaster - and nobody else.
    /// </summary>
    [TestFixture]
    public class AddressesTests
    {

        #region AnUnknownRecipientIsRefusedAtRCPT()

        /// <summary>
        /// Over SMTP: 550 5.1.1 for nobody, 250 for an account in any case and
        /// quoted form, the postmaster and an alias - from the moment it is added
        /// to the moment it, or its account, is removed.
        /// </summary>
        [Test]
        [CancelAfter(30_000)]
        public async Task AnUnknownRecipientIsRefusedAtRCPT(CancellationToken CancellationToken)
        {

            await using var server = await TestServer.Start();
            using var client       = await server.Connect(CancellationToken);

            await server.Type("user add bob");
            await client.Say("MAIL FROM:<alice@client.test>");

            Task<String> Rcpt(String Address) => client.Say($"RCPT TO:<{Address}>");

            var nobody      = await Rcpt("nobody@example.org");
            var account     = await Rcpt("bob@example.org");
            var otherForms  = new[] { await Rcpt("BOB@Example.ORG"), await Rcpt("\"bob\"@example.org"), await Rcpt("bob@localhost") };
            var postmaster  = new[] { await Rcpt("postmaster@example.org"), await Rcpt("Postmaster") };
            var before      = await Rcpt("info@example.org");

            var added       = await server.Type("alias add info@example.org bob");
            var after       = await Rcpt("Info@example.org");
            var listed      = await server.Type("alias");

            await server.Type("user remove bob");
            var accountGone = await Rcpt("info@example.org");

            Assert.Multiple(() => {
                Assert.That(nobody,          Does.StartWith("550 5.1.1"));
                Assert.That(account,         Does.StartWith("250"));
                Assert.That(otherForms,      Has.All.StartsWith("250"));
                Assert.That(postmaster,      Has.All.StartsWith("250"), "RFC 5321 4.5.1");
                Assert.That(before,          Does.StartWith("550 5.1.1"));
                Assert.That(added.Single(),  Is.EqualTo("'bob' has info@example.org now."));
                Assert.That(after,           Does.StartWith("250"));
                Assert.That(listed,          Has.Some.Contains("info@example.org").And.Some.EndsWith("bob"));
                Assert.That(accountGone,     Does.StartWith("550 5.1.1"), "an alias for nobody is nobody's");
            });

        }

        #endregion

        #region AnAccountSendsAsItsOwnAddressesAlone()

        /// <summary>
        /// Signed in: its own address and its aliases, one at another domain among
        /// them, in the envelope and in From:. Another's is 550 5.7.1, wherever it
        /// stands.
        /// </summary>
        [Test]
        [CancelAfter(30_000)]
        public async Task AnAccountSendsAsItsOwnAddressesAlone(CancellationToken CancellationToken)
        {

            await using var server = await TestServer.Start();

            await server.Type("user add bob");
            await server.Type("user add alice alice-password");
            await server.Type("alias add sales@example.org alice");
            await server.Type("alias add alice@elsewhere.example alice");

            using var client  = await server.SignIn("alice", "alice-password", CancellationToken);

            Task<String> Send(String From, String? Author = null)
                => client.Send(From, "bob@example.org", $"From: {Author ?? From}");

            var own           = new[] { await Send("alice@example.org"),
                                        await Send("Alice@Example.org"),
                                        await Send("sales@example.org", "Sales <sales@example.org>"),
                                        await Send("alice@elsewhere.example"),
                                        await Send("", "alice@example.org") };

            var others        = new[] { await Send("bob@example.org"),
                                        await Send("nobody@example.org"),
                                        await Send("postmaster@example.org"),
                                        await Send("alice@third.example"),
                                        await Send("alice@example.org", "\"alice@example.org\" <bob@example.org>"),
                                        await Send("",                  "bob@example.org") };

            await server.Type("alias remove sales@example.org");
            var afterRemoval  = await Send("sales@example.org");

            Assert.Multiple(() => {
                Assert.That(own,           Has.All.StartsWith("250"));
                Assert.That(others,        Has.All.StartsWith("550 5.7.1"));
                Assert.That(afterRemoval,  Does.StartWith("550 5.7.1"));
            });

        }

        #endregion

        #region ACatchAllTakesWhatIsNobodyElses()

        [Test]
        public async Task ACatchAllTakesWhatIsNobodyElses()
        {

            await using var server = await TestServer.Start(settings => settings.LocalDomains = [ "example.org", "example.net" ]);

            await server.Type("user add bob");
            await server.Type("user add carol@example.net");
            await server.Type("alias add *@example.org admin");
            await server.Type("alias add sales@example.org bob");
            await server.Type("alias add sales@example.org admin");

            var addresses = server.Instance.Addresses;

            Assert.Multiple(() => {
                Assert.That(addresses.AccountsOf("anything@example.org"),  Is.EqualTo(new[] { "admin" }));
                Assert.That(addresses.AccountsOf("bob@example.org"),       Is.EqualTo(new[] { "bob" }),            "bob's, so not the catch-all's");
                Assert.That(addresses.AccountsOf("sales@example.org"),     Is.EquivalentTo(new[] { "admin", "bob" }));
                Assert.That(addresses.AccountsOf("anything@example.net"),  Is.Empty,                                "another domain");
                Assert.That(addresses.AccountsOf("carol@example.net"),     Is.EqualTo(new[] { "carol@example.net" }));
                Assert.That(addresses.AccountsOf("carol@example.org"),     Is.EqualTo(new[] { "admin" }),          "an account named by an address has that one");
                Assert.That(addresses.AccountsOf("bob@elsewhere.example"), Is.Empty,                                "no local domain");
            });

        }

        #endregion

        #region TheAliasesFileKeepsWhatItDoesNotKnow()

        /// <summary>
        /// Comments stay, a repeated and a senseless alias are refused, and an
        /// address goes from one account or from all.
        /// </summary>
        [Test]
        public void TheAliasesFileKeepsWhatItDoesNotKnow()
        {

            var directory = TestServer.NewFolder();

            try
            {

                var aliases = new AliasesFile(Path.Combine(directory, "aliases.txt"));

                Assert.That(aliases.Read(), Is.Empty);

                File.WriteAllLines(aliases.Path, [ "# mine", "info@example.org: alice,bob" ]);

                Assert.Multiple(() => {

                    Assert.That(aliases.Add("Info@Example.org",   "bob"),    Does.Contain("already"));
                    Assert.That(aliases.Add("no address",         "bob"),    Does.Contain("is no address"));
                    Assert.That(aliases.Add("*@",                 "bob"),    Does.Contain("is no address"));
                    Assert.That(aliases.Add("a:b@example.org",    "bob"),    Does.Contain("is no address"));
                    Assert.That(aliases.Add("info@example.org",   "carol"),  Is.Null);
                    Assert.That(aliases.Read().Single().Accounts,            Is.EqualTo(new[] { "alice", "bob", "carol" }));

                    Assert.That(aliases.Remove("info@example.org", "dave"),  Does.Contain("does not have"));
                    Assert.That(aliases.Remove("info@example.org", "bob"),   Is.Null);
                    Assert.That(aliases.Read().Single().Accounts,            Is.EqualTo(new[] { "alice", "carol" }));
                    Assert.That(aliases.Remove("info@example.org"),          Is.Null);
                    Assert.That(aliases.Remove("info@example.org"),          Does.Contain("no alias"));
                    Assert.That(File.ReadAllLines(aliases.Path),             Is.EqualTo(new[] { "# mine" }));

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
