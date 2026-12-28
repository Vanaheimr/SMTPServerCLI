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

using System.Net.Sockets;
using System.Text;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI.Systemd
{

    /// <summary>
    /// The units --systemd-unit and --systemd-socket write: the service, with
    /// the switches it was asked with on its ExecStart= line, and the socket
    /// unit that binds the SMTP ports for it - see docs/systemd.md.
    /// </summary>
    public static class SystemdUnit
    {

        /// <summary>The name both units go by, so that the socket starts the service.</summary>
        public const String Name            = "smtpservercli";

        /// <summary>Where the service keeps what it makes and receives: StateDirectory=.</summary>
        public const String StateDirectory  = "/var/lib/" + Name;


        #region Service(Settings, Arguments, Program = null)

        /// <summary>
        /// The service unit: the program started with the given switches, as a
        /// user made for it, its folders in <see cref="StateDirectory"/>.
        /// </summary>
        /// <param name="Settings">What the switches made of the settings.</param>
        /// <param name="Arguments">The switches, without --systemd-unit.</param>
        /// <param name="Program">What starts the program; this process by default.</param>
        public static IEnumerable<String> Service(ServerSettings          Settings,
                                                  IReadOnlyList<String>   Arguments,
                                                  IReadOnlyList<String>?  Program = null)
        {

            var arguments = new List<String>(Arguments);

            // A file named relative to where this was typed is somewhere else
            // under systemd, which starts the service in its state directory.
            for (var i = 0; i + 1 < arguments.Count; i++)
                switch (arguments[i])
                {

                    case "--certificate":
                    case "--config":
                    case "--mailstore":
                        arguments[i + 1] = Absolute(arguments[i + 1]);
                        break;

                    case "--authorize-ssh-key" when arguments[i + 1].IndexOf('=') is var equals and > 0:
                        arguments[i + 1] = arguments[i + 1][..(equals + 1)] + Absolute(arguments[i + 1][(equals + 1)..]);
                        break;

                }

            // The folders: the state directory, unless a switch said otherwise.
            // The defaults - beside a checkout, or the current directory - are
            // nothing a service should depend on.
            if (!arguments.Contains("--config"))
                arguments.AddRange([ "--config",    StateDirectory + "/config" ]);

            if (!arguments.Contains("--mailstore"))
                arguments.AddRange([ "--mailstore", Settings.ConfigurationFilePath is not null && Settings.MailStoragePath != ServerSettings.DefaultFolder("mailstore")
                                                        ? Settings.MailStoragePath
                                                        : StateDirectory + "/mailstore" ]);

            // The configuration file may hold a password, so it is root's alone: systemd
            // reads it and gives the service a copy (LoadCredential=, %d is the folder
            // of those). What it says about paths is relative to the file itself, not
            // to that copy, and so goes along as switches.
            var credential = Settings.ConfigurationFilePath;

            if (credential is not null)
            {

                while (arguments.IndexOf("--config-file") is var index and >= 0)
                    arguments.RemoveRange(index, 2);

                if (Settings.CertificatePath is String certificate && !arguments.Contains("--certificate"))
                    arguments.AddRange([ "--certificate", Absolute(certificate) ]);

            }

            var lowPorts = SMTPPorts(Settings).Where(port => port < 1024).ToArray();

            // The socket unit binds the SMTP ports alone: the certificate authority's
            // question comes to a port the server binds itself.
            var lowAcme  = Settings.AcmeEnabled && Settings.AcmePort < 1024;

            yield return $"# {Name}.service - written by SMTPServerCLI --systemd-unit";
            yield return  "#";
            yield return $"#   ... --systemd-unit   | sudo tee /etc/systemd/system/{Name}.service";
            yield return $"#   ... --systemd-socket | sudo tee /etc/systemd/system/{Name}.socket";
            yield return  "#   sudo systemctl daemon-reload";
            yield return $"#   sudo systemctl enable --now {Name}.socket {Name}.service";
            yield return  "#";
            yield return $"# The socket unit binds the SMTP ports and hands them over, so that the";
            yield return $"# server needs no capability for ports below 1024. Without it, the server";
            yield return $"# binds them itself, with the capability below.";
            yield return $"# The command line is served over SSH: ssh -p {Settings.SSHPort} <account>@127.0.0.1";
            yield return $"# Its folders are in {StateDirectory}. The first start's password is not in the";
            yield return $"# journal, but in {StateDirectory}/{FirstStartFile.Name}: read it once, then delete it.";
            yield return  "";
            yield return  "[Unit]";
            yield return  "Description=SMTP server (Hermod SMTPServerCLI)";
            yield return  "Wants=network-online.target";
            yield return  "After=network-online.target";
            yield return  "";
            yield return  "[Service]";
            yield return  "# Ready once its ports are bound - it says so (READY=1) - not once started.";
            yield return  "Type=notify";
            yield return  "NotifyAccess=main";

            if (credential is not null)
                yield return $"LoadCredential={ConfigurationFile.FileName}:{credential.Replace("%", "%%")}";

            yield return $"ExecStart={String.Join(" ", (Program ?? ThisProgram()).Concat(arguments).Select(Quote))}" +
                         (credential is not null ? $" --config-file %d/{ConfigurationFile.FileName}" : "");

            yield return $"WorkingDirectory={StateDirectory}";
            yield return $"StateDirectory={Name}";
            yield return  "StateDirectoryMode=0700";
            yield return  "DynamicUser=yes";
            yield return  "Restart=on-failure";
            yield return  "RestartSec=5s";
            yield return  "# 2: the switches or the configuration file make no sense. They will not in 5s.";
            yield return  "RestartPreventExitStatus=2";
            yield return  "";

            if (lowPorts.Length > 0 || lowAcme)
            {
                yield return lowAcme
                                 ? $"# For {Settings.AcmePort}, where the certificate authority asks, with the socket unit as well."
                                 : $"# For {String.Join(", ", lowPorts)} without the socket unit; with it, both lines can go.";
                yield return  "AmbientCapabilities=CAP_NET_BIND_SERVICE";
                yield return  "CapabilityBoundingSet=CAP_NET_BIND_SERVICE";
            }
            else
                yield return  "CapabilityBoundingSet=";

            yield return  "NoNewPrivileges=yes";
            yield return  "ProtectSystem=strict";
            yield return  "ProtectHome=read-only";
            yield return  "PrivateTmp=yes";
            yield return  "PrivateDevices=yes";
            yield return  "ProtectKernelTunables=yes";
            yield return  "ProtectKernelModules=yes";
            yield return  "ProtectControlGroups=yes";
            // AF_NETLINK: .NET reads the network interfaces through it, and
            // the DNS client asks them for its name servers - without it the
            // server dies at its start, "Address family not supported".
            yield return  "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK";
            yield return  "LockPersonality=yes";
            yield return  "";
            yield return  "[Install]";
            yield return  "WantedBy=multi-user.target";

        }

        #endregion

        #region Socket(Settings)

        /// <summary>
        /// The socket unit: a ListenStream= for each SMTP port on each listen
        /// address. The server takes each socket by its port.
        /// </summary>
        /// <param name="Settings">What the switches made of the settings.</param>
        public static IEnumerable<String> Socket(ServerSettings Settings)
        {

            yield return $"# {Name}.socket - written by SMTPServerCLI --systemd-socket";
            yield return  "#";
            yield return $"# Binds the SMTP ports for {Name}.service and hands them over when it starts";
            yield return  "# (socket activation): the server needs no capability for ports below 1024,";
            yield return  "# and the ports stay bound while it restarts. Written for the same switches";
            yield return  "# as the service unit - a port changed there needs a line changed here.";
            yield return  "";
            yield return  "[Unit]";
            yield return  "Description=SMTP server sockets (Hermod SMTPServerCLI)";
            yield return  "";
            yield return  "[Socket]";
            yield return  "# Each address in its own family: an IPv4 client is seen as itself, never";
            yield return  "# as ::ffff:a.b.c.d - which is what SPF and the blocklists are asked about.";
            yield return  "BindIPv6Only=ipv6-only";

            foreach (var port in SMTPPorts(Settings))
                foreach (var address in Settings.ListenAddresses)
                    yield return $"ListenStream={(address.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{address}]" : address.ToString())}:{port}";

            yield return  "";
            yield return  "[Install]";
            yield return  "WantedBy=sockets.target";

        }

        #endregion


        #region (private static) Absolute(Path)

        /// <summary>
        /// The path from the current directory, where it is relative; as it is
        /// where it begins at a root - "/etc/..." stays itself on every system.
        /// </summary>
        private static String Absolute(String Path)

            => System.IO.Path.IsPathRooted(Path)
                   ? Path
                   : System.IO.Path.GetFullPath(Path);

        #endregion

        #region (private static) SMTPPorts(Settings)

        /// <summary>
        /// The MTA, submission and implicit-TLS ports. The last is bound once
        /// there is a certificate, and a first start generates one.
        /// </summary>
        private static UInt16[] SMTPPorts(ServerSettings Settings)

            => [ Settings.Port, Settings.SubmissionPort, Settings.ImplicitTlsPort ];

        #endregion

        #region (private static) ThisProgram()

        /// <summary>
        /// What started this process: the program itself where it was published
        /// with its own executable, the dotnet host and the assembly otherwise.
        /// </summary>
        private static IReadOnlyList<String> ThisProgram()
        {

            var process   = Environment.ProcessPath ?? "SMTPServerCLI";
            var assembly  = typeof(SystemdUnit).Assembly.Location;

            return Path.GetFileNameWithoutExtension(process).Equals("dotnet", StringComparison.OrdinalIgnoreCase) && assembly.Length > 0
                       ? [ process, assembly ]
                       : [ process ];

        }

        #endregion

        #region (internal static) Quote(Word)

        /// <summary>
        /// A word as systemd reads it on ExecStart=: in double quotes where it
        /// has to be, % and $ doubled, which systemd would expand otherwise.
        /// </summary>
        internal static String Quote(String Word)
        {

            var escaped = Word.Replace("%", "%%").Replace("$", "$$");

            if (escaped.Length > 0 && escaped.All(c => Char.IsAsciiLetterOrDigit(c) || "-_./:=@,+[]".Contains(c)))
                return escaped;

            var quoted = new StringBuilder("\"");

            foreach (var c in escaped)
                quoted.Append(c is '"' or '\\' ? $"\\{c}" : c.ToString());

            return quoted.Append('"').ToString();

        }

        #endregion

    }

}
