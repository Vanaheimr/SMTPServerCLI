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

using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI
{

    /// <summary>
    /// Whose an address is: what decides at RCPT whether there is anybody to
    /// take mail for it, and whether who signed in may send as it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// An account has the address of its own name at every local domain -
    /// "alice" is alice@example.org - or, where its name is an address, that
    /// one alone. aliases.txt gives it more. "*@example.org" there is whatever
    /// address of the domain is nobody else's.
    /// </para>
    /// <para>
    /// Without this, a message for nobody was taken and stored, and a sender
    /// who mistyped never heard of it. Hermod never asks about the postmaster:
    /// RFC 5321 §4.5.1 has every server take the mail for it.
    /// </para>
    /// <para>
    /// The same addresses are the ones an account sends as, in MAIL FROM and in
    /// the From: and Sender: of the message (RFC 6409 §6.1). An alias may be at a
    /// domain that is not local: mail for it goes elsewhere, but whoever has it
    /// may send as it.
    /// </para>
    /// </remarks>
    /// <param name="Settings">What the server runs with: its local domains, and the addresses its reports come from.</param>
    /// <param name="Users">The accounts.</param>
    /// <param name="Aliases">Their other addresses.</param>
    public sealed class AccountAddresses(ServerSettings  Settings,
                                         UsersFile       Users,
                                         AliasesFile     Aliases) : IRecipientValidator,
                                                                    ISenderValidator
    {

        #region AccountsOf(Address)

        /// <summary>
        /// The accounts an address belongs to; none where it is nobody's. An
        /// alias for an account that is gone is nobody's.
        /// </summary>
        /// <param name="Address">A mailbox, local-part "@" domain.</param>
        public IReadOnlyList<String> AccountsOf(String Address)
        {

            var domain   = SmtpPath.DomainOf(Address);

            if (domain.Length == 0)
                return [];

            var name     = SmtpPath.UnquotedLocalPartOf(Address);
            var local    = IsLocalDomain(domain);
            var users    = Users.  Read();
            var aliases  = Aliases.Read();

            String[] Existing(IEnumerable<Alias> Of)
                => [.. users.Select(user => user.Name).
                             Where (user => Of.Any(alias => alias.Accounts.Contains(user, StringComparer.OrdinalIgnoreCase)))];

            var owners   = users.Where (user => user.Name.Contains('@')
                                                    ? AliasesFile.Same(user.Name, Address)
                                                    : local && user.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).
                                 Select(user => user.Name).
                                 Union (Existing(aliases.Where(alias => !alias.Address.StartsWith("*@") && AliasesFile.Same(alias.Address, Address)))).
                                 ToArray();

            return owners.Length > 0
                       ? owners
                       : Existing(aliases.Where(alias => alias.Address.StartsWith("*@") && Idna.SameDomain(alias.Address[2..], domain)));

        }

        #endregion

        #region CheckAsync(recipient, ct)

        /// <summary>
        /// Whether anybody takes mail for a recipient at a local domain:
        /// an account, or this server itself for the reports it asks for.
        /// </summary>
        public Task<RecipientCheck> CheckAsync(String             recipient,
                                               CancellationToken  ct   = default)
        {

            var domain  = SmtpPath.DomainOf(recipient);

            // alice@[192.0.2.10], this server's own address: alice at any of its domains.
            var known   = domain.StartsWith('[')
                              ? SMTPServerInstance.LocalDomains(Settings.LocalDomains).
                                                   Any(local => AccountsOf($"{SmtpPath.LocalPartOf(recipient)}@{local}").Count > 0)
                              : AccountsOf(recipient).Count > 0 ||
                                AliasesFile.Same(recipient, Settings.DmarcReportAddress) ||
                                AliasesFile.Same(recipient, Settings.TlsRptReportAddress);

            return Task.FromResult(known
                                       ? RecipientCheck.Accept
                                       : RecipientCheck.Unknown);

        }

        #endregion

        #region CheckAsync(user, address, ct)

        /// <summary>
        /// Whether an account may send as an address: where it is one of its own.
        /// </summary>
        public Task<SenderCheck> CheckAsync(String             user,
                                            String             address,
                                            CancellationToken  ct   = default)

            => Task.FromResult(AccountsOf(address).Contains(user, StringComparer.OrdinalIgnoreCase)
                                   ? SenderCheck.Accept
                                   : SenderCheck.NotAllowed);

        #endregion

        #region (private) IsLocalDomain(Domain)

        private Boolean IsLocalDomain(String Domain)

            => SMTPServerInstance.LocalDomains(Settings.LocalDomains).Any(local => Idna.SameDomain(local, Domain));

        #endregion

    }

}
