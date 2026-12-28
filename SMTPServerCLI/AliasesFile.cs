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

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI
{

    /// <summary>
    /// One line of aliases.txt: an address, and the accounts it belongs to.
    /// </summary>
    /// <param name="Address">The address; "*@domain" is every address of the domain that is nobody else's.</param>
    /// <param name="Accounts">The names of the accounts.</param>
    public sealed record Alias(String    Address,
                               String[]  Accounts);


    /// <summary>
    /// The addresses accounts have beside the one of their own name, in
    /// aliases.txt next to users.txt: one line each,
    /// <c>info@example.org: alice, bob</c>.
    /// </summary>
    /// <remarks>
    /// Read whenever it is asked, so a line written by hand counts at the next
    /// RCPT. Comments and lines this class does not understand are kept.
    /// </remarks>
    /// <param name="Path">The file.</param>
    public sealed class AliasesFile(String Path)
    {

        #region Data

        private readonly Lock padlock = new();

        #endregion

        #region Properties

        /// <summary>The file; there is none before the first alias.</summary>
        public String Path { get; } = Path;

        #endregion


        #region Read()

        /// <summary>
        /// The aliases in the file, in its order; none when there is no file.
        /// </summary>
        public IReadOnlyList<Alias> Read()
        {
            lock (padlock)
                return [.. Lines().Select(Parse).OfType<Alias>()];
        }

        #endregion

        #region Add(Address, Account)

        /// <summary>
        /// Give an account an address, beside whoever has it already.
        /// </summary>
        /// <param name="Address">A mailbox, or "*@domain".</param>
        /// <param name="Account">The account's name.</param>
        /// <returns>Null when done, or why not.</returns>
        public String? Add(String  Address,
                           String  Account)
        {

            if (!IsAddress(Address))
                return $"'{Address}' is no address: name@domain, or *@domain for every address of a domain that is nobody else's.";

            lock (padlock)
            {

                var lines  = Lines();
                var index  = lines.FindIndex(line => Parse(line) is Alias alias && Same(alias.Address, Address));

                if (index < 0)
                    lines.Add(Line(Address, [ Account ]));

                else
                {

                    var alias = Parse(lines[index])!;

                    if (alias.Accounts.Contains(Account, StringComparer.OrdinalIgnoreCase))
                        return $"'{Account}' has {alias.Address} already.";

                    lines[index] = Line(alias.Address, [.. alias.Accounts, Account]);

                }

                Write(lines);

                return null;

            }

        }

        #endregion

        #region Remove(Address, Account = null)

        /// <summary>
        /// Take an address from an account, or from everybody.
        /// </summary>
        /// <param name="Address">The address, as it was added.</param>
        /// <param name="Account">The account; everybody who has it when null.</param>
        /// <returns>Null when done, or why not.</returns>
        public String? Remove(String   Address,
                              String?  Account   = null)
        {
            lock (padlock)
            {

                var lines  = Lines();
                var index  = lines.FindIndex(line => Parse(line) is Alias alias && Same(alias.Address, Address));

                if (index < 0)
                    return $"There is no alias '{Address}'.";

                var alias  = Parse(lines[index])!;
                var left   = Account is null
                                 ? []
                                 : alias.Accounts.Where(account => !account.Equals(Account, StringComparison.OrdinalIgnoreCase)).ToArray();

                if (left.Length == alias.Accounts.Length)
                    return $"'{Account}' does not have {alias.Address}.";

                if (left.Length == 0)
                    lines.RemoveAt(index);

                else
                    lines[index] = Line(alias.Address, left);

                Write(lines);

                return null;

            }
        }

        #endregion


        #region (static) IsAddress(Text)

        /// <summary>
        /// Whether a text can be the address of an alias.
        /// </summary>
        public static Boolean IsAddress(String Text)

            => !Text.Any(c => c is ':' or ',' or '#' || Char.IsWhiteSpace(c)) &&
               SmtpPath.IsMailbox(Text.StartsWith("*@") ? "any" + Text[1..] : Text);

        #endregion

        #region (static) Same(A, B)

        /// <summary>
        /// Whether two addresses are one: the names without regard to case and
        /// in whatever quoted form, the domains as the DNS compares them.
        /// </summary>
        public static Boolean Same(String  A,
                                   String  B)

            => SmtpPath.UnquotedLocalPartOf(A).Equals(SmtpPath.UnquotedLocalPartOf(B), StringComparison.OrdinalIgnoreCase) &&
               Idna.SameDomain(SmtpPath.DomainOf(A), SmtpPath.DomainOf(B));

        #endregion


        #region (private) Lines() / Parse(Line) / Line(Address, Accounts) / Write(Lines)

        private List<String> Lines()

            => File.Exists(Path)
                   ? [.. File.ReadAllLines(Path)]
                   : [ "# Addresses accounts have beside their own name's, one a line - address: account, account",
                       "# *@domain is every address of a domain that is nobody else's (catch-all).",
                       "# Manage them at the server's command line: alias add | remove",
                       "" ];

        private static Alias? Parse(String Line)
        {

            var colon = Line.IndexOf(':');

            if (colon < 0 || Line.TrimStart().StartsWith('#'))
                return null;

            var address   = Line[..colon].Trim();
            var accounts  = Line[(colon + 1)..].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

            return IsAddress(address) && accounts.Length > 0
                       ? new Alias(address, accounts)
                       : null;

        }

        private static String Line(String Address, String[] Accounts)

            => $"{Address}: {String.Join(", ", Accounts)}";

        private void Write(IEnumerable<String> Lines)
        {

            var temporary = $"{Path}.{Environment.ProcessId}.tmp";

            using (var writer = new StreamWriter(PrivateFiles.Create(temporary)))
                foreach (var line in Lines)
                    writer.WriteLine(line);

            File.Move(temporary, Path, overwrite: true);

        }

        #endregion

    }

}
