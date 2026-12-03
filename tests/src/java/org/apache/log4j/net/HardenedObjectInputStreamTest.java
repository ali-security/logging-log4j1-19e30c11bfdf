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
package org.apache.log4j.net;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InvalidObjectException;
import java.io.ObjectOutputStream;
import java.lang.reflect.Constructor;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Hashtable;
import java.util.List;
import java.util.Map;
import java.util.Set;

import junit.framework.TestCase;

import org.apache.log4j.Hierarchy;
import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.apache.log4j.MDC;
import org.apache.log4j.spi.LoggingEvent;
import org.apache.log4j.spi.RootLogger;

/**
 * Tests for {@link HardenedObjectInputStream} collection count limiting
 * that mitigates CVE-2023-26464.
 *
 * CVE-2023-26464: Deeply nested hash-based collection structures cause
 * exponential hashCode() computation during deserialization, leading
 * to Denial of Service. The fix limits the total number of Map/Collection
 * instances that can be deserialized in a single object graph.
 */
public class HardenedObjectInputStreamTest extends TestCase {

    /** How long a receiver may take to drop a malicious connection. */
    public static final long TIMEOUT = 10000;

    private byte[] serialize(Object obj) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        oos.writeObject(obj);
        oos.close();
        return bos.toByteArray();
    }

    private void assertRejected(HardenedObjectInputStream hois) throws Exception {
        try {
            hois.readObject();
            fail("Nested collections should be rejected");
        } catch (InvalidObjectException e) {
            assertTrue("Should mention collection limit",
                    e.getMessage().indexOf("collection") >= 0);
        } finally {
            hois.close();
        }
    }

    /**
     * Returns a HashSet holding a HashMap nested <code>depth</code> levels
     * deep, every level mapping <code>fanOut</code> keys to the same
     * next-level map: its hashCode() visits fanOut^depth maps while only
     * depth + 2 collections are serialized. The set is filled before the maps
     * so that building it stays cheap; the cost lands on the reader, whose
     * HashSet.readObject() hashes the outermost map.
     */
    public static Set hashSetOfNestedMaps(int depth, int fanOut) {
        Map top = new HashMap();
        Set set = new HashSet();
        set.add(top);
        Map current = top;
        for (int level = 0; level < depth; level++) {
            Map next = new HashMap();
            for (int i = 0; i < fanOut; i++) {
                current.put(new Integer(i), next);
            }
            current = next;
        }
        current.put("foo", "bar");
        return set;
    }

    /**
     * Returns a logging event whose MDC copy holds <code>value</code>, as
     * SocketAppender would send it.
     */
    public static LoggingEvent loggingEventWithMDCValue(Object value) {
        MDC.put("payload", value);
        try {
            LoggingEvent event = new LoggingEvent(Logger.class.getName(),
                    Logger.getLogger(HardenedObjectInputStreamTest.class),
                    Level.INFO, "message", null);
            event.getMDCCopy();
            return event;
        } finally {
            MDC.remove("payload");
        }
    }

    /**
     * CVE-2023-26464: The exact attack payload from the logback advisory.
     * Deeply nested HashSet structures that cause exponential hashCode()
     * computation. The collection count limit must reject this before
     * the computation becomes dangerous.
     */
    public void testDeeplyNestedHashSetRejected() throws Exception {
        // Build the CVE-2023-26464 attack payload: deeply nested HashSets
        // that form a DAG causing O(2^N) hashCode() computation
        Set root = new HashSet();
        Set s1 = root;
        Set s2 = new HashSet();
        for (int i = 0; i < 100; i++) {
            Set t1 = new HashSet();
            Set t2 = new HashSet();
            t1.add("foo");
            s1.add(t1);
            s1.add(t2);
            s2.add(t1);
            s2.add(t2);
            s1 = t1;
            s2 = t2;
        }
        byte[] serialized = serialize(root);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        try {
            hois.readObject();
            fail("Deeply nested HashSet should be rejected due to collection count limit");
        } catch (InvalidObjectException e) {
            // Our resolveObject-based collection count limit caught it (pre-JDK 9)
            assertTrue("Should mention collection limit",
                    e.getMessage().indexOf("collection") >= 0);
        } catch (java.io.InvalidClassException e) {
            // On JDK 9+, the built-in ObjectInputFilter may reject it first
            // with "filter status: REJECTED". Either way, the attack is blocked.
        } finally {
            hois.close();
        }
    }

    /**
     * Nested HashMaps sharing their values: a handful of maps, well under
     * the collection count limit, whose hashCode() still costs
     * 32^5 = 33 million map visits (32^n for n levels).
     */
    public void testNestedHashMapsWithSharedValuesRejected() throws Exception {
        byte[] serialized = serialize(hashSetOfNestedMaps(5, 32));

        assertRejected(new HardenedObjectInputStream(
                new ByteArrayInputStream(serialized), new String[0]));
    }

    /**
     * Nested lists repeating the same element, used as a Hashtable key:
     * a handful of lists whose hashCode() costs 32^5 list visits.
     */
    public void testRepeatedListReferencesRejected() throws Exception {
        List top = new ArrayList();
        Hashtable table = new Hashtable();
        table.put(top, "value");
        List current = top;
        for (int level = 0; level < 5; level++) {
            List next = new ArrayList();
            for (int i = 0; i < 32; i++) {
                current.add(next);
            }
            current = next;
        }
        current.add("foo");
        byte[] serialized = serialize(table);

        assertRejected(new HardenedObjectInputStream(
                new ByteArrayInputStream(serialized), new String[0]));
    }

    /**
     * Map entries nested in each other hash both their key and value, so a
     * chain of 24 java.util.AbstractMap.SimpleEntry objects (JDK 6+) costs
     * 2^24 hashCode() calls without nesting a single Map or Collection.
     */
    public void testNestedMapEntriesRejected() throws Exception {
        Constructor simpleEntry;
        try {
            simpleEntry = Class.forName("java.util.AbstractMap$SimpleEntry")
                    .getConstructor(new Class[] { Object.class, Object.class });
        } catch (ClassNotFoundException e) {
            // no serializable Map.Entry on this JRE
            return;
        }
        Object entry = simpleEntry.newInstance(new Object[] { "foo", "bar" });
        for (int level = 0; level < 24; level++) {
            entry = simpleEntry.newInstance(new Object[] { entry, entry });
        }
        List holder = new ArrayList();
        Set set = new HashSet();
        set.add(holder);
        holder.add(entry);
        byte[] serialized = serialize(set);

        assertRejected(new HardenedObjectInputStream(
                new ByteArrayInputStream(serialized), new String[0]));
    }

    /**
     * Collections read by an earlier readAdaptedObject() call on the same
     * stream can be referenced again; each read may then multiply the
     * hashCode() cost of the previous ones by 32.
     */
    public void testCollectionsReadEarlierOnTheStreamAreSized() throws Exception {
        List shared = new ArrayList();
        List current = shared;
        for (int level = 0; level < 2; level++) {
            List next = new ArrayList();
            for (int i = 0; i < 32; i++) {
                current.add(next);
            }
            current = next;
        }
        current.add("foo");
        List wrapper = new ArrayList();
        Hashtable table = new Hashtable();
        table.put(wrapper, "value");
        for (int i = 0; i < 32; i++) {
            wrapper.add(shared);
        }

        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        oos.writeObject(shared);
        // no reset: the table refers back to the list written above
        oos.writeObject(table);
        oos.close();

        HardenedObjectInputStream hois = new HardenedObjectInputStream(
                new ByteArrayInputStream(bos.toByteArray()), new String[0]);
        try {
            assertTrue(hois.readAdaptedObject() instanceof List);
            hois.readAdaptedObject();
            fail("Collections built on earlier reads should be rejected");
        } catch (InvalidObjectException e) {
            assertTrue("Should mention collection limit",
                    e.getMessage().indexOf("collection") >= 0);
        } finally {
            hois.close();
        }
    }

    /**
     * Every readAdaptedObject() call gets its own collection budget, so a
     * long-lived connection keeps accepting ordinary events, including ones
     * that refer back to a collection sent earlier.
     */
    public void testSequentialReadsGetTheirOwnBudget() throws Exception {
        List roles = new ArrayList();
        roles.add("admin");
        roles.add("user");
        int reads = 3 * HardenedObjectInputStream.MAX_COLLECTION_COUNT;

        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        for (int i = 0; i < reads; i++) {
            Hashtable mdc = new Hashtable();
            mdc.put("user", "user" + i);
            mdc.put("roles", roles);
            oos.writeObject(mdc);
        }
        oos.close();

        HardenedObjectInputStream hois = new HardenedObjectInputStream(
                new ByteArrayInputStream(bos.toByteArray()), new String[0]);
        for (int i = 0; i < reads; i++) {
            Hashtable mdc = (Hashtable) hois.readAdaptedObject();
            assertEquals("user" + i, mdc.get("user"));
            assertEquals(roles, mdc.get("roles"));
        }
        hois.close();
    }

    /**
     * SocketServer path: a SocketAppender client sends a logging event whose
     * MDC holds nested maps costing 32^7 hashCode() calls. SocketNode must
     * drop the connection instead of hashing them.
     */
    public void testSocketNodeRejectsNestedCollections() throws Exception {
        ServerSocket serverSocket = new ServerSocket(0);
        Socket client = new Socket("localhost", serverSocket.getLocalPort());
        Socket accepted = serverSocket.accept();
        try {
            ObjectOutputStream oos = new ObjectOutputStream(client.getOutputStream());
            // the stream header is read by the SocketNode constructor
            oos.flush();
            SocketNode node = new SocketNode(accepted,
                    new Hierarchy(new RootLogger(Level.DEBUG)));
            oos.writeObject(loggingEventWithMDCValue(hashSetOfNestedMaps(7, 32)));
            oos.flush();

            Thread reader = new Thread(node);
            reader.setDaemon(true);
            reader.start();
            reader.join(TIMEOUT);
            assertFalse("SocketNode is still deserializing the nested collections",
                    reader.isAlive());
        } finally {
            client.close();
            accepted.close();
            serverSocket.close();
        }
    }

    /**
     * A moderate number of nested collections (within the limit) should
     * still be allowed. This tests that normal LoggingEvent-like payloads
     * with a few Hashtables work fine.
     */
    public void testModerateCollectionsAllowed() throws Exception {
        // Simulate a LoggingEvent with MDC (Hashtable) containing a few entries
        Hashtable mdc = new Hashtable();
        mdc.put("user", "alice");
        mdc.put("session", "abc123");
        mdc.put("requestId", "req-456");
        byte[] serialized = serialize(mdc);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        Object result = hois.readObject();
        assertTrue(result instanceof Hashtable);
        assertEquals("alice", ((Hashtable) result).get("user"));
        hois.close();
    }

    /**
     * Simple non-collection objects should work unaffected.
     */
    public void testStringAllowed() throws Exception {
        byte[] serialized = serialize("hello world");

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        assertEquals("hello world", hois.readObject());
        hois.close();
    }
}
