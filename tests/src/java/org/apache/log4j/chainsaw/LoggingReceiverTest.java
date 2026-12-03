/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.log4j.chainsaw;

import java.io.ObjectOutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;

import junit.framework.TestCase;

import org.apache.log4j.net.HardenedObjectInputStreamTest;

/**
 * Chainsaw path of CVE-2023-26464: a client sends a logging event whose MDC
 * holds nested collections costing 32^7 hashCode() calls to deserialize.
 */
public class LoggingReceiverTest extends TestCase {

    public void testReceiverDropsNestedCollections() throws Exception {
        ServerSocket probe = new ServerSocket(0);
        int port = probe.getLocalPort();
        probe.close();
        LoggingReceiver receiver = new LoggingReceiver(new MyTableModel(), port);
        receiver.start();

        Socket client = new Socket("localhost", port);
        try {
            client.setSoTimeout((int) HardenedObjectInputStreamTest.TIMEOUT);
            ObjectOutputStream oos = new ObjectOutputStream(client.getOutputStream());
            oos.writeObject(HardenedObjectInputStreamTest.loggingEventWithMDCValue(
                    HardenedObjectInputStreamTest.hashSetOfNestedMaps(7, 32)));
            oos.flush();

            // the receiver closes the connection once it rejects the event
            assertEquals(-1, client.getInputStream().read());
        } catch (SocketTimeoutException e) {
            fail("LoggingReceiver is still deserializing the nested collections");
        } catch (SocketException e) {
            // connection reset: closed with part of the event left unread
        } finally {
            client.close();
        }
    }
}
