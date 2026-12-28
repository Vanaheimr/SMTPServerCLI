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

using org.GraphDefined.Vanaheimr.CLI;
using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI
{

    /// <summary>
    /// The addresses accounts have beside the one of their own name: list
    /// them, give an account one, take one away.
    /// </summary>
    /// <remarks>
    /// Written to aliases.txt, which counts from the next command on. Mail for an
    /// address at a local domain that is nobody's is refused, and an account
    /// sends as its own addresses alone.
    /// </remarks>
    /// <param name="CLI">The command line.</param>
    public class AliasCommand(SMTPCLI CLI) : ACLICommand<SMTPCLI>(CLI),
                                             ICLICommand
    {

        #region Data

        /// <summary>
        /// The name this is typed as.
        /// </summary>
        public static readonly String CommandName = nameof(AliasCommand)[..^7].ToLowerFirstChar();

        private static readonly String[] subcommands = [ "list", "add", "remove" ];

        #endregion

        #region Suggest(Arguments)

        public override IEnumerable<SuggestionResponse> Suggest(String[] Arguments)
        {

            if (Arguments.Length == 1)
                return SMTPCLI.Is(CommandName, Arguments[0])
                           ? SMTPCLI.CompleteNext   (CommandName, subcommands)
                           : SMTPCLI.CompleteCommand(CommandName, Arguments[0]);

            if (!SMTPCLI.Is(CommandName, Arguments[0]))
                return [];

            var what = Arguments[1].ToLowerInvariant();

            if (Arguments.Length == 2)
                return what == "remove"
                           ? SMTPCLI.CompleteNext($"{CommandName} remove", Addresses())
                           : SMTPCLI.CompleteWord(CommandName, Arguments[1], subcommands);

            if (Arguments.Length == 3)
                return what switch {
                           "remove" => SMTPCLI.CompleteWord($"{CommandName} remove", Arguments[2], Addresses()),
                           "add"    => SMTPCLI.CompleteNext($"{CommandName} add {Arguments[2]}", Accounts()),
                           _        => []
                       };

            if (Arguments.Length == 4 && what is "add" or "remove")
                return SMTPCLI.CompleteWord($"{CommandName} {what} {Arguments[2]}", Arguments[3], Accounts());

            return [];

        }

        #endregion

        #region Execute(Arguments, CancellationToken)

        public override Task<String[]> Execute(String[]           Arguments,
                                               CancellationToken  CancellationToken)

            => Task.FromResult(Run(Arguments));

        private String[] Run(String[] Arguments)
        {

            var aliases  = cli.Server.Aliases;
            var what     = Arguments.Length > 1 ? Arguments[1].ToLowerInvariant() : "list";

            switch (what)
            {

                case "list" when Arguments.Length <= 2:
                {

                    var all      = aliases.Read();
                    var domains  = SMTPServerInstance.LocalDomains(cli.Server.Settings.LocalDomains);
                    var names    = $"Every account has the address of its name at {String.Join(", ", domains)}.";

                    if (all.Count == 0)
                        return [ $"{names} There are no aliases: 'alias add <address> <account>' adds one." ];

                    var existing = Accounts().ToHashSet(StringComparer.OrdinalIgnoreCase);

                    return [
                        $"{names} Beside those, in {aliases.Path}:",
                        .. all.Select(alias => $"  {alias.Address,-32} {String.Join(", ", alias.Accounts.Select(account => existing.Contains(account)
                                                                                                                              ? account
                                                                                                                              : $"{account} (no such account)"))}")
                    ];

                }

                case "add" when Arguments.Length == 4:
                {

                    if (!Accounts().Contains(Arguments[3], StringComparer.OrdinalIgnoreCase))
                        return [ $"There is no account '{Arguments[3]}'." ];

                    if (aliases.Add(Arguments[2], Arguments[3]) is String refused)
                        return [ refused ];

                    cli.Server.Logger.Log(LogLevel.Info, $"{cli.Who} gave '{Arguments[3]}' the address {Arguments[2]}.");

                    return [ Arguments[2].StartsWith("*@")
                                 ? $"'{Arguments[3]}' has every address at {Arguments[2][2..]} now that is nobody else's."
                                 : $"'{Arguments[3]}' has {Arguments[2]} now." ];

                }

                case "remove" when Arguments.Length is 3 or 4:
                {

                    var account = Arguments.Length == 4 ? Arguments[3] : null;

                    if (aliases.Remove(Arguments[2], account) is String refused)
                        return [ refused ];

                    cli.Server.Logger.Log(LogLevel.Info, $"{cli.Who} removed the alias {Arguments[2]}{(account is not null ? $" of '{account}'" : "")}.");

                    return [ account is not null
                                 ? $"'{account}' no longer has {Arguments[2]}."
                                 : $"{Arguments[2]} is no alias any more." ];

                }

                default:
                    return [ $"Usage: {Help()}" ];

            }

        }

        #endregion

        #region Help()

        public override String Help()

            => $"{CommandName} [list | add <address> <account> | remove <address> [<account>]] - " +
                "the addresses accounts have beside their own name's; *@domain is every one that is nobody else's; " +
                "mail for an address that is nobody's is refused, and an account sends as its own alone";

        #endregion


        #region (private) Addresses() / Accounts()

        private IEnumerable<String> Addresses()

            => cli.Server.Aliases.Read().Select(alias => alias.Address);

        private IEnumerable<String> Accounts()

            => cli.Server.Users.Read().Select(account => account.Name);

        #endregion

    }

}
