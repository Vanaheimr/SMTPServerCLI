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

using System.Runtime.InteropServices;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI
{

    /// <summary>
    /// Files for the server's own account alone: keys, password hashes, mail.
    /// </summary>
    /// <remarks>
    /// Under Unix, a new file is readable by everybody on the machine unless
    /// somebody says otherwise. <see cref="KeepNewFilesPrivate"/> says so for
    /// the whole process - Hermod writes the mail, the queue and the DKIM key -
    /// and what holds a secret is made 0600 by its own writer as well. Windows
    /// has no such modes: there, a file inherits the access list of its folder.
    /// </remarks>
    public static class PrivateFiles
    {

        #region Data

        /// <summary>Read and write for the owner, nothing for anybody else: 0600.</summary>
        public const UnixFileMode FileMode       = UnixFileMode.UserRead | UnixFileMode.UserWrite;

        /// <summary>The same for a directory: 0700.</summary>
        public const UnixFileMode DirectoryMode  = FileMode | UnixFileMode.UserExecute;

        private const UnixFileMode others        = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
                                                   UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

        #endregion


        #region KeepNewFilesPrivate()

        [DllImport("libc", EntryPoint = "umask")]
        private static extern UInt32 SetUMask(UInt32 Mask);

        /// <summary>
        /// Have every file and folder this process makes from now on be its
        /// owner's alone, whoever makes it (umask 077). Nothing under Windows.
        /// </summary>
        public static void KeepNewFilesPrivate()
        {
            if (!OperatingSystem.IsWindows())
                SetUMask(0x3F);   // 0077
        }

        #endregion

        #region CreateDirectory(Path)

        /// <summary>
        /// Make a directory for the owner alone. One that is there already
        /// stays as it is: it may be somebody's on purpose.
        /// </summary>
        public static void CreateDirectory(String Path)
        {

            if (OperatingSystem.IsWindows())
                Directory.CreateDirectory(Path);

            else
                Directory.CreateDirectory(Path, DirectoryMode);

        }

        #endregion

        #region Create(Path)

        /// <summary>
        /// A new file for the owner alone from its first moment, to be written;
        /// one with this name is replaced, its mode with it.
        /// </summary>
        public static FileStream Create(String Path)
        {

            File.Delete(Path);

            var options = new FileStreamOptions {
                              Mode    = System.IO.FileMode.CreateNew,
                              Access  = FileAccess.Write
                          };

            if (!OperatingSystem.IsWindows())
                options.UnixCreateMode = FileMode;

            return new FileStream(Path, options);

        }

        #endregion

        #region IsOpenToOthers(Path)

        /// <summary>
        /// Whether anybody but the owner may do anything with a file or a
        /// directory. Never under Windows, where the mode does not say.
        /// </summary>
        public static Boolean IsOpenToOthers(String Path)

            => !OperatingSystem.IsWindows() &&
               (File.Exists(Path) || Directory.Exists(Path)) &&
               (File.GetUnixFileMode(Path) & others) != 0;

        #endregion

        #region Close(Path)

        /// <summary>
        /// Take a file away from everybody but its owner, where it is not
        /// theirs alone yet.
        /// </summary>
        /// <returns>Whether there was anything to take away.</returns>
        public static Boolean Close(String Path)
        {

            if (OperatingSystem.IsWindows() || !IsOpenToOthers(Path))
                return false;

            File.SetUnixFileMode(Path, FileMode);

            return true;

        }

        #endregion

    }

}
