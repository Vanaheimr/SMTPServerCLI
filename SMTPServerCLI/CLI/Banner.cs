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
    /// What somebody who just started the server needs to know: where it
    /// answers, what it was built from, where its files are, who it is and how
    /// it treats mail - and, in a box, what has to be done before it is let
    /// near the Internet.
    /// </summary>
    /// <remarks>
    /// The same lines 'config' prints at the prompt, so that what scrolled away
    /// can be had back without a restart.
    /// </remarks>
    public static class Banner
    {

        #region Data

        /// <summary>
        /// Where the values begin.
        /// </summary>
        public const Int32 Column = 19;

        #endregion


        #region Lines(Server)

        /// <summary>
        /// The banner, line by line, beginning and ending with an empty one.
        /// </summary>
        /// <param name="Server">The started server.</param>
        /// <param name="AtStart">Whether this is the banner at the start, which alone says what the first start generated - the password of its account among it, which is shown once.</param>
        public static IReadOnlyList<String> Lines(SMTPServerInstance  Server,
                                                  Boolean             AtStart   = true)
        {

            var settings  = Server.Settings;
            var accounts  = Server.Users.Read();

            var lines     = new List<String> { "" };

            void Add(String Label, String Value)
            {

                var said = Value.Split('\n');

                lines.Add($"  {Label}".PadRight(Column) + said[0]);

                foreach (var more in said.Skip(1))
                    lines.Add(new String(' ', Column) + more);

            }

            foreach (var (label, value) in Server.Listeners())
                Add(label, value);

            if (Server.SSH is SSHService ssh)
            {
                var keyed = ssh.Accounts.AccountsWithKeys();
                Add("SSH",         $"{ssh.URL} - the command line\n{ssh.HostKey}\n" +
                                   (keyed.Count == 0
                                        ? "no account has a key yet: --authorize-ssh-key <account>=<file.pub>"
                                        : $"accounts with a key: {String.Join(", ", keyed)}"));
            }
            else
                Add("SSH",         "off");

            Add("built from",      String.Join("\n", SMTPServerInstance.BuiltFrom()));

            Add("hostname",        settings.Hostname);
            Add("local domains",   String.Join(", ", SMTPServerInstance.LocalDomains(settings.LocalDomains)) +
                                   " - mail for accounts and aliases is stored here; anything else is relayed, for accounts only");
            Add("configuration",   settings.ConfigDirectory +
                                   (settings.ConfigurationFilePath is String file
                                        ? $"\nsettings from {file}"
                                        : $"\nno {ConfigurationFile.FileName} - --write-config prints one"));
            Add("mail store",      settings.MailStoragePath);
            Add("accounts",        $"{accounts.Count} in {settings.UsersFilePath}, {Server.Aliases.Read().Count} alias(es)");

            Add("TLS certificate", String.Join("\n", Certificate(Server)));

            Add("DKIM signing",    $"{settings.DkimSelector}._domainkey.{settings.DkimDomain} - 'dns' prints the record to publish");
            Add("inbound checks",  String.Join(", ", new[] { settings.VerifySpf   ? "SPF"   : null,
                                                             settings.VerifyDkim  ? "DKIM"  : null,
                                                             settings.VerifyDmarc ? "DMARC" : null,
                                                             "ARC" }.OfType<String>()) + " - recorded in every stored message" +
                                   (settings.RejectOnDmarcPolicy ? "; what fails DMARC under p=reject is refused" : ""));
            Add("DNS blocklists",  settings.BlocklistZones.Count > 0
                                       ? $"{String.Join(", ", settings.BlocklistZones.Select(DnsBlocklistConfig.NameOf))} - mail from a client one of them names is " +
                                         (settings.BlocklistAction == DnsBlocklistAction.Reject ? "refused" : "marked (X-DNSBL)")
                                       : "none");
            Add("outbound",        settings.SmartHost is not null
                                       ? $"via smarthost {settings.SmartHost}:{settings.SmartHostPort}" +
                                         (settings.SmartHostUsername is not null ? $" as {settings.SmartHostUsername}" : "")
                                       : "directly to each domain's MX" +
                                         (settings.OutboundRequireStartTls ? ", STARTTLS required" : ", STARTTLS when offered") +
                                         (settings.EnableDane              ? ", DANE"               : ""));
            Add("reports",         $"DMARC {OnOff(settings.EnableDmarcReporting)}, " +
                                   $"TLS-RPT out {OnOff(settings.EnableTlsRptReporting)}, " +
                                   $"TLS-RPT in {OnOff(settings.EnableTlsRptIngestion)}, " +
                                   $"read receipts {OnOff(settings.EnableAutoMdn)}");
            Add("console log",     $"from {CLILogger.Name(Server.Logger.MinimumLevel)} up - 'log' changes it");

            lines.AddRange(Box(Server, accounts, AtStart));

            lines.Add("");

            return lines;

        }

        #endregion

        #region Certificate(Server)

        /// <summary>
        /// The certificate presented now, and where the next one comes from, in
        /// one to three lines: for the banner, and for 'status' months later.
        /// </summary>
        public static IEnumerable<String> Certificate(SMTPServerInstance Server)
        {

            yield return Server.Certificate is { } certificate
                             ? $"{certificate.GetNameInfo(System.Security.Cryptography.X509Certificates.X509NameType.SimpleName, false)}" +
                               $"{(Server.CertificateSelfSigned ? ", self-signed" : "")}, " +
                               $"valid until {certificate.NotAfter:yyyy-MM-dd}"
                             : "none";

            if (Server.ACME is not ACMEService acme)
                yield break;

            yield return acme.Current is not null
                             ? $"from {Server.Settings.AcmeDirectory}, renewed while the server runs"
                             : $"until {Server.Settings.AcmeDirectory} has issued one for {String.Join(", ", acme.Names)}";

            if (acme.LastError is String error)
                yield return $"the last attempt failed: {error.ReplaceLineEndings(" ")}";

        }

        #endregion

        #region (private static) Box(Server, Accounts)

        /// <summary>
        /// What has to be done before the server is let near the Internet, in a
        /// box; nothing where there is nothing to do.
        /// </summary>
        private static IEnumerable<String> Box(SMTPServerInstance          Server,
                                               IReadOnlyList<UserAccount>  Accounts,
                                               Boolean                     AtStart)
        {

            var said = new List<String>();

            if (AtStart && Server.Generated.Count > 0)
            {
                said.Add("First start - generated:");
                said.AddRange(Server.Generated.Select(what => $"  {what}"));
            }

            if (AtStart && Server.FirstStartFile is String file)
            {
                // Under systemd: the banner goes into the journal, the password does not.
                said.Add($"There were no accounts, so one was made up for you: user '{SMTPServerInstance.FirstAccountName}'.");
                said.Add($"  Its password is not in the journal. Read it once, then delete the file:");
                said.Add($"    sudo cat {file}");
                said.Add($"  'user passwd {SMTPServerInstance.FirstAccountName}' changes it, 'user add <name>' adds another.");
            }

            else if (AtStart && Server.FirstStartFileProblem is String problem)
            {
                said.Add($"There were no accounts, so one was made up: user '{SMTPServerInstance.FirstAccountName}'. Its password could");
                said.Add($"  not be written to {problem}");
                said.Add($"  It is not in the journal either. 'user passwd {SMTPServerInstance.FirstAccountName}' over SSH gives it one you know.");
            }

            else if (AtStart && Server.FirstAccountPassword is String password)
            {
                said.Add($"There were no accounts, so one was made up for you, shown this once:");
                said.Add($"  user '{SMTPServerInstance.FirstAccountName}', password '{password}'");
                said.Add($"  'user passwd {SMTPServerInstance.FirstAccountName}' changes it, 'user add <name>' adds another.");
            }

            var wellKnown = Accounts.Where(account => account.WellKnownPassword is not null).ToArray();

            if (wellKnown.Length > 0)
                said.Add($"Accounts with a password everybody knows: " +
                         String.Join(", ", wellKnown.Select(account => $"{account.Name} ('{account.WellKnownPassword}')")) +
                         " - 'user passwd <name>' or 'user remove <name>'.");

            var anyCertificate = Accounts.Where(account => account.CertificateThumbprints.Contains("*")).ToArray();

            if (anyCertificate.Length > 0)
                said.Add($"users.txt says any client certificate at all may authenticate as " +
                         String.Join(", ", anyCertificate.Select(account => $"'{account.Name}'")) +
                         " - older Hermod demo files did. That '*' is ignored: only a certificate whose thumbprint " +
                         "is written down for an account authenticates it. 'user remove <name>' tidies it away.");

            if (Server.CertificateSelfSigned && Server.ACME is null && Server.Settings.Hostname != "localhost")
                said.Add($"The TLS certificate is self-signed: replace {Server.CertificatePath} with a real one " +
                         $"for {Server.Settings.Hostname}, give --certificate <file.pfx>, or have --acme fetch one.");

            if (Server.Certificate is { } certificate && !certificate.MatchesHostname(Server.Settings.Hostname))
                said.Add($"The TLS certificate is not for '{Server.Settings.Hostname}': " +
                         $"{certificate.GetNameInfo(System.Security.Cryptography.X509Certificates.X509NameType.SimpleName, false)}.");

            if (said.Count == 0)
                yield break;

            yield return "";
            yield return "  ┌─ Read this " + new String('─', 65);

            // A line that begins indented is part of the one before it, and
            // stays as far in when it is broken.
            foreach (var line in said)
            {

                var indent = new String(' ', line.Length - line.TrimStart(' ').Length);

                foreach (var wrapped in Usage.Wrap(line, $"  │ {indent}", $"  │   {indent}"))
                    yield return wrapped;

            }

            yield return "  └" + new String('─', 77);

        }

        #endregion

        #region (private static) OnOff(Value)

        private static String OnOff(Boolean Value)

            => Value ? "on" : "off";

        #endregion

    }

}
