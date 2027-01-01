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

using System.Globalization;
using System.Net.Sockets;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI
{

    /// <summary>
    /// One SMTP server, with a prompt, until 'quit', Ctrl+C or SIGTERM.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Every default lives in <see cref="Configuration"/>, a server's own settings
    /// in its <see cref="ConfigurationFile"/>; a switch changes one for this start
    /// and is written nowhere. The crypto material - the TLS
    /// certificate and the DKIM key pair - is generated on the first start into
    /// the repository's config/ folder, so a fresh clone runs with a single
    /// "dotnet run".
    /// </para>
    /// <para>
    /// What the server is and does lives in Hermod. What is here is the
    /// wiring (<see cref="SMTPServerInstance"/>), the words for it - the
    /// switches, the banner - and the commands the prompt understands, one
    /// file each in CLI/CLICommands.
    /// </para>
    /// <para>
    /// Exit codes: 0 after a stop that was asked for, 1 when the server could
    /// not start, 2 when the switches made no sense.
    /// </para>
    /// </remarks>
    public static class Program
    {

        #region Main(Arguments)

        public static async Task<Int32> Main(String[] Arguments)
        {

            Console.OutputEncoding = System.Text.Encoding.UTF8;

            // Before the first file is written: keys, password hashes, mail and queue
            // are for this server's own account, not for everybody on the machine.
            PrivateFiles.KeepNewFilesPrivate();

            #region Switches

            var settings = new ServerSettings();

            // The file first: what a switch says goes over it.
            if (LoadConfigurationFile(Arguments, settings) is Int32 fileExitCode)
                return fileExitCode;

            if (Parse(Arguments, settings) is Int32 exitCode)
                return exitCode;

            #endregion

            #region The server

            // From before the start until after the shutdown: the ports answer
            // before the start is through. Made before the server, so that it is
            // let go of after it.
            using var stop = new StopRequest();

            var logger = new CLILogger(settings.ConsoleLogLevel);

            // Made inside the try as well: what fails while the server is put
            // together - before it starts - is said and ends with 1 like any
            // other start that failed. Thrown out of Main, it was an unhandled
            // exception, which .NET ends with abort(): SIGABRT and a core dump,
            // and under systemd a "crash" instead of a reason.
            SMTPServerInstance? created = null;

            try
            {
                created = new SMTPServerInstance(settings, logger);
                await created.Start();
            }
            catch (Exception e)
            {

                Console.Error.WriteLine();

                Usage.Say(Console.Error, e switch {

                    SocketException { SocketErrorCode: SocketError.AddressAlreadyInUse }
                        => $"The SMTP server could not start: one of its ports - {settings.Port}, {settings.SubmissionPort}, " +
                           $"{settings.ImplicitTlsPort}{(settings.SSHEnabled ? $", SSH {settings.SSHPort}" : "")}" +
                           $"{(settings.AcmeEnabled ? $", {settings.AcmePort} for the certificate authority" : "")} - is in use already. " +
                            "Another instance? --port, --submission-port, --implicit-tls-port and --ssh-port choose others.",

                    // Windows needs no privileges for any port. It says this of a
                    // port somebody has on every address when it is asked for on
                    // one, and of those it keeps for itself.
                    SocketException { SocketErrorCode: SocketError.AccessDenied } when OperatingSystem.IsWindows()
                        => $"The SMTP server could not start: one of its ports - {settings.Port}, {settings.SubmissionPort}, " +
                           $"{settings.ImplicitTlsPort}{(settings.SSHEnabled ? $", SSH {settings.SSHPort}" : "")}" +
                           $"{(settings.AcmeEnabled ? $", {settings.AcmePort} for the certificate authority" : "")} - is taken: by " +
                            "another program that listens on every address, or by Windows itself, whose ports " +
                            "'netsh interface ipv4 show excludedportrange protocol=tcp' lists. " +
                            "--port, --submission-port, --implicit-tls-port and --ssh-port choose others.",

                    SocketException { SocketErrorCode: SocketError.AccessDenied }
                        => $"The SMTP server could not start: it may not bind one of its ports - {settings.Port}, " +
                           $"{settings.SubmissionPort}, {settings.ImplicitTlsPort}{(settings.AcmeEnabled ? $", {settings.AcmePort}" : "")}. Ports below 1024 need privileges: " +
                            "CAP_NET_BIND_SERVICE on Linux, or a port-forward.",

                    System.Security.Cryptography.CryptographicException
                        => $"The SMTP server could not start: its certificate could not be read - {e.Message} " +
                            "Is --certificate-password (or tls.certificatePassword in the configuration file) the file's?",

                    _   => $"The SMTP server could not start: {e.Message}"

                });

                if (settings.ConsoleLogLevel == LogLevel.Debug)
                    Console.Error.WriteLine(e);

                if (created is not null)
                    await created.DisposeAsync();

                return 1;

            }

            await using var server = created;

            #endregion

            #region What somebody who just started this needs to know

            foreach (var line in Banner.Lines(server))
                Console.WriteLine(line);

            #endregion

            #region The command line, until 'quit', Ctrl+C or SIGTERM

            await new SMTPCLI(server).RunUntilStopped(stop.Requested);

            logger.Log(LogLevel.Info, "Shutdown requested...");

            #endregion

            return 0;

        }

        #endregion


        #region (internal static) LoadConfigurationFile(Arguments, Settings)

        /// <summary>
        /// Read the configuration file: the one --config-file names, or
        /// smtpserver.json in the configuration folder, where there is one. Null to go
        /// on, or the exit code to end with. Not asked for where -h or --version
        /// is: those answer whatever the file is like.
        /// </summary>
        internal static Int32? LoadConfigurationFile(String[]        Arguments,
                                                     ServerSettings  Settings)
        {

            if (Arguments.Any(argument => argument is "-h" or "--help" or "-?" or "/?" or "--version"))
                return null;

            String? After(String Flag)
                => Array.LastIndexOf(Arguments, Flag) is var index and >= 0 && index + 1 < Arguments.Length
                       ? Arguments[index + 1]
                       : null;

            var named  = After("--config-file");
            var file   = named ?? Path.Combine(After("--config") ?? Settings.ConfigDirectory, ConfigurationFile.FileName);

            if (!File.Exists(file))
            {

                if (named is null)
                    return null;

                Usage.Say(Console.Error, $"--config-file: there is no file '{named}'.");
                return 2;

            }

            // "--write-config > config/smtpserver.json": the shell made the file, empty,
            // before it started this program to fill it.
            if (named is null && Arguments.Contains("--write-config") && String.IsNullOrWhiteSpace(ConfigurationFile.ReadText(file)))
                return null;

            var problems = ConfigurationFile.Load(file, Settings);

            foreach (var problem in problems)
                Usage.Say(Console.Error, problem);

            return problems.Count > 0
                       ? 2
                       : null;

        }

        #endregion

        #region (private static) Parse(Arguments, Settings)

        /// <summary>
        /// What the switches said, into the given settings. Null to go on, or the
        /// exit code to end with - after -h or --version, or a switch that made
        /// no sense.
        /// </summary>
        internal static Int32? Parse(String[]        Arguments,
                                    ServerSettings  Settings)
        {

            List<String>?                      localDomains     = null;
            List<System.Net.IPAddress>?        listenAddresses  = null;
            String?                            systemdUnit      = null;
            var                                writeConfig      = false;

            for (var i = 0; i < Arguments.Length; i++)
            {

                var flag = Arguments[i];

                switch (flag)
                {

                    case "-h":
                    case "--help":
                    case "-?":
                    case "/?":
                        foreach (var line in Usage.Lines())
                            Console.WriteLine(line);
                        return 0;

                    case "--version":
                        foreach (var line in SMTPServerInstance.BuiltFrom())
                            Console.WriteLine(line);
                        return 0;

                    case "--systemd-unit":
                    case "--systemd-socket":
                        systemdUnit = flag;
                        break;

                    case "--write-config":
                        writeConfig = true;
                        break;

                    #region Who it is

                    case "--hostname":
                        if (Value(Arguments, ref i, flag, "a hostname") is not String hostname)
                            return 2;
                        Settings.Hostname = hostname.TrimEnd('.').ToLowerInvariant();
                        break;

                    case "--local-domain":
                        if (Value(Arguments, ref i, flag, "a domain") is not String domain)
                            return 2;
                        (localDomains ??= []).Add(domain);
                        break;

                    #endregion

                    #region Where it listens

                    case "--port":
                        if (Port(Arguments, ref i, flag) is not UInt16 port)
                            return 2;
                        Settings.Port = port;
                        break;

                    case "--submission-port":
                        if (Port(Arguments, ref i, flag) is not UInt16 submissionPort)
                            return 2;
                        Settings.SubmissionPort = submissionPort;
                        break;

                    case "--implicit-tls-port":
                        if (Port(Arguments, ref i, flag) is not UInt16 implicitTlsPort)
                            return 2;
                        Settings.ImplicitTlsPort = implicitTlsPort;
                        break;

                    case "--listen":
                        if (Value(Arguments, ref i, flag, "an IP address, or 'any'") is not String listenText)
                            return 2;
                        if (ListenAddresses(listenText) is not System.Net.IPAddress[] addresses)
                        {
                            Usage.Say(Console.Error, $"{flag}: '{listenText}' is no IP address. An IPv4 or IPv6 address, " +
                                                     "0.0.0.0 for every IPv4 address, :: for every IPv6 one, or 'any' for both.");
                            return 2;
                        }
                        foreach (var address in addresses)
                            if (!(listenAddresses ??= []).Contains(address))
                                listenAddresses.Add(address);
                        break;

                    #endregion

                    #region TLS

                    case "--certificate":
                        if (Value(Arguments, ref i, flag, "a PKCS#12 file") is not String certificate)
                            return 2;
                        if (!File.Exists(certificate))
                        {
                            Usage.Say(Console.Error, $"{flag}: there is no file '{certificate}'.");
                            return 2;
                        }
                        Settings.CertificatePath = certificate;
                        break;

                    case "--certificate-password":
                        if (Value(Arguments, ref i, flag, "a password") is not String certificatePassword)
                            return 2;
                        Settings.CertificatePassword = certificatePassword;
                        break;

                    case "--require-starttls":
                        Settings.RequireStartTls = true;
                        break;

                    #endregion

                    #region A certificate from Let's Encrypt

                    case "--acme":
                        Settings.AcmeEnabled = true;
                        break;

                    case "--acme-agree-tos":
                        Settings.AcmeAgreeToTerms = true;
                        break;

                    case "--acme-directory":
                        if (Value(Arguments, ref i, flag, "a certificate authority") is not String acmeDirectory)
                            return 2;
                        Settings.AcmeDirectory = acmeDirectory;
                        break;

                    case "--acme-contact":
                        if (Value(Arguments, ref i, flag, "an e-mail address") is not String acmeContact)
                            return 2;
                        if (!SmtpPath.IsMailbox(acmeContact))
                        {
                            Usage.Say(Console.Error, $"{flag}: '{acmeContact}' is no address.");
                            return 2;
                        }
                        Settings.AcmeContact = acmeContact;
                        break;

                    case "--acme-port":
                        if (Port(Arguments, ref i, flag) is not UInt16 acmePort)
                            return 2;
                        Settings.AcmePort = acmePort;
                        break;

                    #endregion

                    #region DKIM

                    case "--dkim-domain":
                        if (Value(Arguments, ref i, flag, "a domain") is not String dkimDomain)
                            return 2;
                        Settings.DkimDomain = dkimDomain.TrimEnd('.').ToLowerInvariant();
                        break;

                    case "--dkim-selector":
                        if (Value(Arguments, ref i, flag, "a selector") is not String dkimSelector)
                            return 2;
                        if (!ServerSettings.IsDkimSelector(dkimSelector))
                        {
                            Usage.Say(Console.Error, $"{flag}: '{dkimSelector}' cannot be a selector - letters, digits, '-' and '.' only.");
                            return 2;
                        }
                        Settings.DkimSelector = dkimSelector;
                        break;

                    #endregion

                    #region Outgoing mail

                    case "--smarthost":
                        if (Value(Arguments, ref i, flag, "host[:port]") is not String smarthost)
                            return 2;
                        var colon = smarthost.LastIndexOf(':');
                        if (colon > 0 && !smarthost.EndsWith(']'))
                        {
                            if (!UInt16.TryParse(smarthost[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var smarthostPort) ||
                                smarthostPort == 0)
                            {
                                Usage.Say(Console.Error, $"{flag}: '{smarthost[(colon + 1)..]}' is no port.");
                                return 2;
                            }
                            Settings.SmartHostPort = smarthostPort;
                            smarthost = smarthost[..colon];
                        }
                        Settings.SmartHost = smarthost.Trim('[', ']');
                        break;

                    case "--smarthost-user":
                        if (Value(Arguments, ref i, flag, "an account") is not String smarthostUser)
                            return 2;
                        Settings.SmartHostUsername = smarthostUser;
                        break;

                    case "--smarthost-password":
                        if (Value(Arguments, ref i, flag, "a password") is not String smarthostPassword)
                            return 2;
                        Settings.SmartHostPassword = smarthostPassword;
                        break;

                    #endregion

                    #region The command line over SSH

                    case "--ssh-port":
                        if (Port(Arguments, ref i, flag) is not UInt16 sshPort)
                            return 2;
                        Settings.SSHPort = sshPort;
                        break;

                    case "--ssh-any":
                        Settings.SSHAnyAddress = true;
                        break;

                    case "--no-ssh":
                        Settings.SSHEnabled = false;
                        break;

                    case "--authorize-ssh-key":
                        if (Value(Arguments, ref i, flag, "<account>=<file.pub>") is not String authorize)
                            return 2;
                        var equals = authorize.IndexOf('=');
                        if (equals <= 0 || equals == authorize.Length - 1 || !SSHAccounts.IsAccountName(authorize[..equals]))
                        {
                            Usage.Say(Console.Error, $"{flag} wants <account>=<file.pub>, an account name being letters, digits, '.', '-' and '_'; got '{authorize}'.");
                            return 2;
                        }
                        Settings.AuthorizeSSHKeys.Add((authorize[..equals], authorize[(equals + 1)..]));
                        break;

                    #endregion

                    #region Files

                    // Read already, by LoadConfigurationFile.
                    case "--config-file":
                        if (Value(Arguments, ref i, flag, "a file") is null)
                            return 2;
                        break;

                    case "--config":
                        if (Value(Arguments, ref i, flag, "a directory") is not String configDirectory)
                            return 2;
                        Settings.ConfigDirectory = Path.GetFullPath(configDirectory);
                        break;

                    case "--mailstore":
                        if (Value(Arguments, ref i, flag, "a directory") is not String mailStore)
                            return 2;
                        Settings.MailStoragePath = Path.GetFullPath(mailStore);
                        break;

                    #endregion

                    #region The console

                    case "--verbose":
                        Settings.ConsoleLogLevel = LogLevel.Debug;
                        break;

                    case "--quiet":
                        Settings.ConsoleLogLevel = LogLevel.Warning;
                        break;

                    case "--log-level":
                        if (Value(Arguments, ref i, flag, String.Join(", ", CLILogger.Levels)) is not String levelText)
                            return 2;
                        if (!CLILogger.TryParse(levelText, out var level))
                        {
                            Usage.Say(Console.Error, $"{flag}: '{levelText}' is no level. One of {String.Join(", ", CLILogger.Levels)}.");
                            return 2;
                        }
                        Settings.ConsoleLogLevel = level;
                        break;

                    #endregion

                    default:
                        Usage.Say(Console.Error, $"Unknown switch '{flag}'. -h lists them.");
                        return 2;

                }

            }

            if (localDomains is not null)
                Settings.LocalDomains = [.. localDomains];

            if (listenAddresses is not null)
                Settings.ListenAddresses = listenAddresses;

            if (Settings.SmartHostUsername is not null ^ Settings.SmartHostPassword is not null)
            {
                Usage.Say(Console.Error, "--smarthost-user and --smarthost-password go together, in the configuration file as well: an account without a password, " +
                                         "or a password without an account, authenticates nobody.");
                return 2;
            }

            if (Settings.RejectOnDmarcPolicy && !Settings.VerifyDmarc)
            {
                Usage.Say(Console.Error, "\"checks.dmarcReject\" refuses what fails DMARC, and \"checks.dmarc\": false has nobody look: " +
                                         "switch DMARC on, or the refusal off.");
                return 2;
            }

            if (Settings.AcmeEnabled && ACMEService.WhyNot(Settings) is String whyNoCertificate)
            {
                Usage.Say(Console.Error, whyNoCertificate);
                return 2;
            }

            UInt16[] ports = [ Settings.Port, Settings.SubmissionPort, Settings.ImplicitTlsPort,
                               .. Settings.SSHEnabled  ? [ Settings.SSHPort  ] : Array.Empty<UInt16>(),
                               .. Settings.AcmeEnabled ? [ Settings.AcmePort ] : Array.Empty<UInt16>() ];

            if (ports.Distinct().Count() < ports.Length)
            {
                Usage.Say(Console.Error, $"The MTA, submission, implicit-TLS, SSH and ACME ports have to differ: {String.Join(", ", ports)}.");
                return 2;
            }

            // The settings as a file, instead of a start.
            if (writeConfig)
            {

                foreach (var line in ConfigurationFile.Write(Settings))
                    Console.WriteLine(line);

                return 0;

            }

            // A unit instead of a start: written once every switch made sense,
            // with all of them on its ExecStart= line but its own.
            if (systemdUnit is not null)
            {

                var unit = systemdUnit == "--systemd-unit"
                               ? Systemd.SystemdUnit.Service(Settings, [.. Arguments.Where(argument => argument is not ("--systemd-unit" or "--systemd-socket"))])
                               : Systemd.SystemdUnit.Socket (Settings);

                foreach (var line in unit)
                    Console.WriteLine(line);

                return 0;

            }

            return null;

        }

        #endregion

        #region (private static) ListenAddresses(Text)

        /// <summary>
        /// The addresses a --listen means: the one it names, or for 'any' every
        /// IPv4 and every IPv6 address. Null for what is no address.
        /// </summary>
        private static System.Net.IPAddress[]? ListenAddresses(String Text)
        {

            if (Text.Equals("any", StringComparison.OrdinalIgnoreCase))
                return [ System.Net.IPAddress.Any, System.Net.IPAddress.IPv6Any ];

            var text = Text.StartsWith('[') && Text.EndsWith(']')
                           ? Text[1..^1]
                           : Text;

            // IPAddress.TryParse takes "1" for 0.0.0.1, so a number alone
            // passes it; an address here has its dots or its colons.
            return (text.Contains('.') || text.Contains(':')) &&
                   System.Net.IPAddress.TryParse(text, out var address)
                       ? [ address ]
                       : null;

        }

        #endregion

        #region (private static) Value(Arguments, ref Index, Flag, What)

        /// <summary>
        /// The word after a switch, or null after saying that there is none.
        /// </summary>
        private static String? Value(String[]   Arguments,
                                     ref Int32  Index,
                                     String     Flag,
                                     String     What)
        {

            if (Index + 1 < Arguments.Length && !Arguments[Index + 1].StartsWith("--"))
                return Arguments[++Index];

            Usage.Say(Console.Error, $"{Flag} needs {What} after it.");
            return null;

        }

        #endregion

        #region (private static) Port(Arguments, ref Index, Flag)

        /// <summary>
        /// A TCP port after a switch, or null after saying why there is none.
        /// </summary>
        private static UInt16? Port(String[]   Arguments,
                                    ref Int32  Index,
                                    String     Flag)
        {

            if (Value(Arguments, ref Index, Flag, "a port") is not String text)
                return null;

            if (UInt16.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port > 0)
                return port;

            Usage.Say(Console.Error, $"{Flag}: '{text}' is no TCP port - 1 to 65535.");
            return null;

        }

        #endregion

    }

}
