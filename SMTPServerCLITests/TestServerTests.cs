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

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.CLI.Tests
{

    /// <summary>
    /// What the tests with a running server rely on.
    /// </summary>
    [TestFixture]
    public class TestServerTests
    {

        #region APort_IsHandedOutOnce()

        /// <summary>
        /// A server can listen on the port, and whoever looks for one after that
        /// finds it taken, before the server listens and after it has ended.
        /// </summary>
        [Test]
        public void APort_IsHandedOutOnce()
        {

            var port = TestServer.FreePort();

            AssertIsHeld(port);

            using (var server = new TcpListener(System.Net.IPAddress.Any, port))
                server.Start();

            AssertIsHeld(port);

        }

        #endregion

        #region (private static) AssertIsHeld(Port)

        /// <summary>
        /// Another run does the same as this one: it binds a UDP socket.
        /// </summary>
        private static void AssertIsHeld(UInt16 Port)
        {

            using var other = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp) { ExclusiveAddressUse = true };

            Assert.That(() => other.Bind(new IPEndPoint(System.Net.IPAddress.Loopback, Port)),
                        Throws.InstanceOf<SocketException>());

        }

        #endregion

    }

}
