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
    /// Ctrl+C and SIGTERM, what a service manager sends: somebody wants the
    /// server to stop. Listened for from before the server starts until it has
    /// stopped.
    /// </summary>
    /// <remarks>
    /// The server greets on its ports before its start is through. Listened for
    /// only after that, a signal in between - or while the keys of a first start
    /// were being written - ended the process then and there, with 143. Now the
    /// start is brought to its end, and the stop follows at once.
    /// </remarks>
    public sealed class StopRequest : IDisposable
    {

        #region Data

        private readonly TaskCompletionSource      requested   = new (TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly PosixSignalRegistration?  terminated;

        #endregion

        #region Properties

        /// <summary>
        /// Completed once somebody wants the server to stop.
        /// </summary>
        public Task  Requested
            => requested.Task;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Listen for both, until this is disposed of.
        /// </summary>
        public StopRequest()
        {

            Console.CancelKeyPress += OnCancelKeyPress;

            try
            {
                terminated = PosixSignalRegistration.Create(PosixSignal.SIGTERM, context => {
                                 context.Cancel = true;
                                 requested.TrySetResult();
                             });
            }
            catch (PlatformNotSupportedException)
            {
                // Where there is no SIGTERM there is nothing that sends one.
            }

        }

        #endregion


        #region (private) OnCancelKeyPress(Sender, Event)

        /// <summary>
        /// The first Ctrl+C asks for the stop. A second one is not held back
        /// here: a start that hangs can still be ended from the keyboard.
        /// </summary>
        private void OnCancelKeyPress(Object? Sender, ConsoleCancelEventArgs Event)
        {
            if (requested.TrySetResult())
                Event.Cancel = true;
        }

        #endregion

        #region Dispose()

        /// <summary>
        /// Let both end the process again.
        /// </summary>
        public void Dispose()
        {
            Console.CancelKeyPress -= OnCancelKeyPress;
            terminated?.Dispose();
        }

        #endregion

    }

}
