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

using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI.Systemd
{

    /// <summary>
    /// A listening socket systemd handed over: what its .socket unit calls it,
    /// and the socket.
    /// </summary>
    /// <param name="Name">FileDescriptorName= of the unit, the unit's own name by default, or "unknown".</param>
    /// <param name="Socket">The socket, bound and listening.</param>
    public sealed record HandedOverSocket(String  Name,
                                          Socket  Socket)
    {

        /// <summary>The port it is bound to.</summary>
        public UInt16 Port
            => (UInt16) ((IPEndPoint) Socket.LocalEndPoint!).Port;

        /// <summary>"0.0.0.0:25 ('smtpservercli.socket')".</summary>
        public override String ToString()
            => $"{Socket.LocalEndPoint} ('{Name}')";

    }


    /// <summary>
    /// The listening sockets systemd handed over to this process, where a
    /// .socket unit started it (socket activation): bound by systemd before
    /// the server was started, so that ports 25, 465 and 587 need neither root
    /// nor CAP_NET_BIND_SERVICE - and bound still while the server restarts.
    /// </summary>
    /// <remarks>
    /// <para>
    /// What sd_listen_fds(3) does, without libsystemd: LISTEN_PID names this
    /// process, LISTEN_FDS says how many descriptors there are, from 3 up, and
    /// LISTEN_FDNAMES what each is called, separated by colons. The variables
    /// are taken out of the environment once read, and the descriptors closed
    /// on exec, so that nothing this process starts takes them for its own.
    /// </para>
    /// <para>
    /// A socket goes to the port it is bound to, not by its name: the port is
    /// what the switches, the banner and the DNS records say. What is no TCP
    /// socket listening on an IP address is a problem, said in the log.
    /// </para>
    /// </remarks>
    public sealed class SystemdSockets
    {

        #region Data

        /// <summary>The first descriptor systemd hands over (SD_LISTEN_FDS_START).</summary>
        public const Int32 FirstDescriptor = 3;

        private readonly List<HandedOverSocket>  sockets;
        private readonly HashSet<Socket>         taken    = [];
        private readonly Lock                    padlock  = new();

        private static readonly Lazy<SystemdSockets> current = new (() => Of(Environment.GetEnvironmentVariable,
                                                                             Environment.ProcessId,
                                                                             ForgetTheVariables: true));

        #endregion

        #region Properties

        /// <summary>The sockets systemd handed over to this process; none where it did not start it with a .socket unit.</summary>
        public static SystemdSockets            Current
            => current.Value;

        /// <summary>No socket at all.</summary>
        public static SystemdSockets            None      { get; } = new ([]);

        /// <summary>Every socket handed over, in systemd's order.</summary>
        public IReadOnlyList<HandedOverSocket>  All
            => sockets;

        /// <summary>What was handed over and is no socket the server can accept on, a sentence each.</summary>
        public IReadOnlyList<String>            Problems  { get; }

        /// <summary>The sockets no port has taken.</summary>
        public IReadOnlyList<HandedOverSocket>  Untaken
        {
            get
            {
                lock (padlock)
                    return [.. sockets.Where(handedOver => !taken.Contains(handedOver.Socket))];
            }
        }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// The given sockets, as handed over - and what could not be.
        /// </summary>
        public SystemdSockets(IEnumerable<HandedOverSocket>  Sockets,
                              IEnumerable<String>?           Problems = null)
        {
            this.sockets   = [.. Sockets];
            this.Problems  = [.. Problems ?? []];
        }

        #endregion


        #region (static) Of(Variable, ProcessId, Open = null, ForgetTheVariables = false)

        /// <summary>
        /// The sockets the environment says systemd handed over to this process.
        /// </summary>
        /// <param name="Variable">An environment variable's value by its name.</param>
        /// <param name="ProcessId">This process's id, which LISTEN_PID has to name.</param>
        /// <param name="Open">The socket of a descriptor; the descriptor itself, on Linux, by default.</param>
        /// <param name="ForgetTheVariables">Whether the variables are taken out of the environment, and the descriptors closed on exec.</param>
        public static SystemdSockets Of(Func<String, String?>  Variable,
                                        Int32                  ProcessId,
                                        Func<Int32, Socket>?   Open                = null,
                                        Boolean                ForgetTheVariables  = false)
        {

            // LISTEN_PID is checked first: the variables are inherited by every
            // child, and a child must not take what was handed to its parent.
            if (!Int32.TryParse(Variable("LISTEN_PID"), out var pid) || pid != ProcessId ||
                !Int32.TryParse(Variable("LISTEN_FDS"), out var count) || count <= 0)
                return None;

            var names     = Variable("LISTEN_FDNAMES")?.Split(':') ?? [];

            // Forgotten once all three are read.
            if (ForgetTheVariables)
            {
                Environment.SetEnvironmentVariable("LISTEN_PID",     null);
                Environment.SetEnvironmentVariable("LISTEN_FDS",     null);
                Environment.SetEnvironmentVariable("LISTEN_FDNAMES", null);
            }

            var sockets   = new List<HandedOverSocket>();
            var problems  = new List<String>();

            Open ??= OpenDescriptor;

            for (var i = 0; i < count; i++)
            {

                var descriptor  = FirstDescriptor + i;
                var name        = names.Length == count && names[i].Length > 0 ? names[i] : "unknown";

                if (ForgetTheVariables)
                    CloseOnExec(descriptor);

                try
                {

                    var socket = Open(descriptor);

                    if (socket.SocketType is not SocketType.Stream || socket.LocalEndPoint is not IPEndPoint)
                    {
                        problems.Add($"The descriptor {descriptor} ('{name}') systemd handed over is no TCP socket on an IP address: " +
                                     "ListenStream= with a port is what the server accepts on, not ListenDatagram=, a path or a FIFO.");
                        continue;
                    }

                    sockets.Add(new HandedOverSocket(name, socket));

                }
                catch (Exception e)
                {
                    problems.Add($"The descriptor {descriptor} ('{name}') systemd handed over could not be taken as a socket: {e.Message}");
                }

            }

            return new SystemdSockets(sockets, problems);

        }

        #endregion

        #region For(Port)

        /// <summary>
        /// Every socket handed over for the given port - none, one, or one per
        /// address family - and from now on taken.
        /// </summary>
        /// <param name="Port">The port of one of the server's listeners.</param>
        public IReadOnlyList<Socket> For(UInt16 Port)
        {
            lock (padlock)
            {

                var all = sockets.Where(handedOver => handedOver.Port == Port).
                                  Select(handedOver => handedOver.Socket).
                                  ToArray();

                foreach (var socket in all)
                    taken.Add(socket);

                return all;

            }
        }

        #endregion


        #region (private static) OpenDescriptor(Descriptor)

        private static Socket OpenDescriptor(Int32 Descriptor)
        {

            if (!OperatingSystem.IsLinux())
                throw new PlatformNotSupportedException("Sockets are handed over by systemd on Linux only.");

            // Not owned: the socket is the unit's, and outlives the process.
            return new Socket(new SafeSocketHandle(Descriptor, ownsHandle: false));

        }

        #endregion

        #region (private static) CloseOnExec(Descriptor)

        private const Int32 F_GETFD    = 1;
        private const Int32 F_SETFD    = 2;
        private const Int32 FD_CLOEXEC = 1;

        [DllImport("libc", SetLastError = true)]
        private static extern Int32 fcntl(Int32 Descriptor, Int32 Command, Int32 Argument);

        /// <summary>
        /// Close the descriptor in whatever this process starts, as sd_listen_fds(3)
        /// does: systemd hands it over open across exec.
        /// </summary>
        private static void CloseOnExec(Int32 Descriptor)
        {

            if (!OperatingSystem.IsLinux())
                return;

            try
            {
                var flags = fcntl(Descriptor, F_GETFD, 0);
                if (flags >= 0)
                    fcntl(Descriptor, F_SETFD, flags | FD_CLOEXEC);
            }
            catch (Exception)
            {
                // Where libc cannot be asked, a child sees the socket, and does nothing with it.
            }

        }

        #endregion

    }

}
