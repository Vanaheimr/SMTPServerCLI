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

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI.Systemd
{

    /// <summary>
    /// Whether systemd started this process as a service, and where its state
    /// directory is - read from the variables systemd sets for every unit.
    /// </summary>
    /// <remarks>
    /// Under systemd, the console goes into the journal, which every member of
    /// the groups adm and systemd-journal may read, and which keeps it for
    /// months. A password does not belong there: the first start writes it into
    /// a file of the state directory instead (see <see cref="FirstStartFile"/>).
    /// </remarks>
    public sealed class SystemdService
    {

        #region Properties

        /// <summary>The service, as the environment of this process says.</summary>
        public static SystemdService  Current
            => Of(Environment.GetEnvironmentVariable, OperatingSystem.IsLinux());

        /// <summary>No service: started at a terminal, or by anything but systemd.</summary>
        public static SystemdService  None       { get; } = new (false, null);

        /// <summary>Whether systemd started this process as (part of) a unit: INVOCATION_ID is set, on Linux.</summary>
        public Boolean                IsService  { get; }

        /// <summary>The directory StateDirectory= made for the service (STATE_DIRECTORY, the first where there are several); null without one.</summary>
        public String?                StateDirectory  { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// A service, or none, with or without a state directory.
        /// </summary>
        /// <param name="IsService">Whether systemd started this process.</param>
        /// <param name="StateDirectory">The service's state directory.</param>
        public SystemdService(Boolean  IsService,
                              String?  StateDirectory)
        {
            this.IsService       = IsService;
            this.StateDirectory  = IsService ? StateDirectory : null;
        }

        #endregion


        #region (static) Of(Variable, OnLinux)

        /// <summary>
        /// What the environment says.
        /// </summary>
        /// <param name="Variable">An environment variable's value by its name.</param>
        /// <param name="OnLinux">Whether this runs on Linux, where alone systemd starts anything.</param>
        public static SystemdService Of(Func<String, String?>  Variable,
                                        Boolean                OnLinux)
        {

            if (!OnLinux || String.IsNullOrEmpty(Variable("INVOCATION_ID")))
                return None;

            // "Multiple directories may be specified, separated by colons."
            var stateDirectory = Variable("STATE_DIRECTORY")?.Split(':', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();

            return new SystemdService(true, stateDirectory);

        }

        #endregion

    }


    /// <summary>
    /// Where a first start under systemd puts the password it made up, rather
    /// than into the journal: first-start.txt, readable by the service alone -
    /// and by root, who reads it once and deletes it.
    /// </summary>
    public static class FirstStartFile
    {

        /// <summary>The file's name.</summary>
        public const String Name = "first-start.txt";

        #region Write(Directory, Account, Password, SSHPort)

        /// <summary>
        /// Write the account and its password into first-start.txt of the given
        /// directory, readable and writable by the owner alone (0600), and give
        /// back the file's path.
        /// </summary>
        /// <param name="Directory">The service's state directory.</param>
        /// <param name="Account">The account made up.</param>
        /// <param name="Password">Its password.</param>
        /// <param name="SSHPort">The port of the command line over SSH; null where SSH is off.</param>
        public static String Write(String   Directory,
                                   String   Account,
                                   String   Password,
                                   UInt16?  SSHPort)
        {

            var path = Path.Combine(Directory, Name);

            // A file from before keeps its mode: only a new one is made 0600.
            if (File.Exists(path))
                File.Delete(path);

            var options = new FileStreamOptions {
                              Mode    = FileMode.CreateNew,
                              Access  = FileAccess.Write
                          };

            if (!OperatingSystem.IsWindows())
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

            using (var writer = new StreamWriter(path, options))
            {
                writer.WriteLine("The first start of the SMTP server found no accounts, so it made up one:");
                writer.WriteLine();
                writer.WriteLine($"  user      {Account}");
                writer.WriteLine($"  password  {Password}");
                writer.WriteLine();
                writer.WriteLine("It is kept nowhere else - users.txt holds only a hash of it.");
                if (SSHPort is UInt16 port)
                    writer.WriteLine($"'user passwd {Account}' at the command line (ssh -p {port} <account>@127.0.0.1) changes it.");
                writer.WriteLine("Write it down, then delete this file.");
            }

            return path;

        }

        #endregion

    }

}
