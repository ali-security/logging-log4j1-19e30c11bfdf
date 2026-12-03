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

import junit.framework.TestCase;

import org.apache.log4j.Logger;
import org.apache.log4j.VectorAppender;
import org.apache.log4j.spi.LoggingEvent;
import org.apache.log4j.spi.ThrowableInformation;

import javax.jms.Topic;
import javax.jms.TopicConnectionFactory;
import javax.naming.Context;
import javax.naming.InitialContext;
import javax.naming.NameNotFoundException;
import javax.naming.NamingException;
import javax.naming.spi.InitialContextFactory;
import java.io.IOException;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Hashtable;
import java.util.Vector;

/**
 * Tests that {@link JMSSink} only performs JNDI lookups in the java: namespace
 * (CVE-2022-23302). An attacker controlling the TopicConnectionFactory or
 * Topic binding name must not be able to make JMSSink contact a remote
 * LDAP server.
 */
public class JMSSinkTest extends TestCase {

  static final String TCF_NAME = "java:comp/env/jms/TopicConnectionFactory";
  static final String TOPIC_NAME = "java:comp/env/jms/Topic";

  /** Names looked up through the stub initial context. */
  static final Vector LOOKUPS = new Vector();

  private String previousFactory;
  private VectorAppender appender;
  private FakeLdapServer ldapServer;

  public JMSSinkTest(final String testName) {
    super(testName);
  }

  protected void setUp() throws Exception {
    LOOKUPS.removeAllElements();
    previousFactory = System.getProperty(Context.INITIAL_CONTEXT_FACTORY);
    System.setProperty(Context.INITIAL_CONTEXT_FACTORY,
                       StubContextFactory.class.getName());
    appender = new VectorAppender();
    Logger.getLogger(JMSSink.class).addAppender(appender);
    ldapServer = new FakeLdapServer();
    ldapServer.start();
  }

  protected void tearDown() throws Exception {
    ldapServer.shutdown();
    Logger.getLogger(JMSSink.class).removeAppender(appender);
    if (previousFactory == null) {
      System.getProperties().remove(Context.INITIAL_CONTEXT_FACTORY);
    } else {
      System.setProperty(Context.INITIAL_CONTEXT_FACTORY, previousFactory);
    }
  }

  /**
   * A TopicConnectionFactory binding name pointing to an attacker controlled
   * LDAP server must be rejected before any connection is made.
   */
  public void testLdapTopicConnectionFactoryNameIsRejected() throws Exception {
    String attackerName = ldapServer.url("cn=Exploit");

    new JMSSink(attackerName, TOPIC_NAME, "user", "password");

    assertFalse("JMSSink contacted the attacker's LDAP server",
                ldapServer.shutdown());
    assertRestrictionLogged(attackerName);
  }

  /**
   * A Topic binding name pointing to an attacker controlled LDAP server must
   * be rejected before any connection is made, even when the
   * TopicConnectionFactory lookup succeeds.
   */
  public void testLdapTopicNameIsRejected() throws Exception {
    String attackerName = ldapServer.url("cn=Exploit");

    new JMSSink(TCF_NAME, attackerName, "user", "password");

    assertTrue("TopicConnectionFactory was not looked up",
               LOOKUPS.contains(TCF_NAME));
    assertFalse("JMSSink contacted the attacker's LDAP server",
                ldapServer.shutdown());
    assertRestrictionLogged(attackerName);
  }

  /**
   * The lookup helper must not resolve names outside the java: namespace.
   */
  public void testLookupHelperRejectsLdapName() throws Exception {
    String attackerName = ldapServer.url("cn=Exploit");

    try {
      JMSSink.lookup(new InitialContext(), attackerName);
      fail("lookup of " + attackerName + " should have been rejected");
    } catch (NamingException e) {
      assertEquals(JNDIUtil.RESTRICTION_MSG + attackerName, e.getMessage());
    }
    assertFalse("JMSSink contacted the attacker's LDAP server",
                ldapServer.shutdown());
  }

  /**
   * Names in the java: namespace are still resolved.
   */
  public void testJavaNamespaceNamesAreResolved() throws Exception {
    new JMSSink(TCF_NAME, TOPIC_NAME, "user", "password");

    assertTrue(LOOKUPS.contains(TCF_NAME));
    assertTrue(LOOKUPS.contains(TOPIC_NAME));
    assertEquals(0, appender.getVector().size());
    assertFalse(ldapServer.shutdown());
  }

  private void assertRestrictionLogged(final String name) {
    Vector events = appender.getVector();
    for (int i = 0; i < events.size(); i++) {
      LoggingEvent event = (LoggingEvent) events.elementAt(i);
      ThrowableInformation info = event.getThrowableInformation();
      if (info != null && info.getThrowable() instanceof NamingException
          && (JNDIUtil.RESTRICTION_MSG + name).equals(
                 info.getThrowable().getMessage())) {
        return;
      }
    }
    fail("Expected rejection of JNDI name [" + name + "] to be logged");
  }

  /**
   * Initial context factory returning a context that knows the
   * TopicConnectionFactory and Topic bindings in the java: namespace.
   */
  public static class StubContextFactory implements InitialContextFactory {
    public Context getInitialContext(final Hashtable environment) {
      return (Context) Proxy.newProxyInstance(
          JMSSinkTest.class.getClassLoader(),
          new Class[] { Context.class },
          new StubContextHandler());
    }
  }

  private static final class StubContextHandler implements InvocationHandler {
    public Object invoke(final Object proxy, final Method method,
                         final Object[] args) throws Throwable {
      if ("lookup".equals(method.getName()) && args != null
          && args.length == 1) {
        String name = String.valueOf(args[0]);
        LOOKUPS.addElement(name);
        if (TCF_NAME.equals(name)) {
          return stub(TopicConnectionFactory.class);
        }
        if (TOPIC_NAME.equals(name)) {
          return stub(Topic.class);
        }
        throw new NameNotFoundException(name);
      }
      return new StubHandler().invoke(proxy, method, args);
    }
  }

  /**
   * Returns stubs for interface return types and null otherwise, enough to
   * let JMSSink connect and subscribe.
   */
  private static final class StubHandler implements InvocationHandler {
    public Object invoke(final Object proxy, final Method method,
                         final Object[] args) {
      String name = method.getName();
      if ("equals".equals(name) && args != null && args.length == 1) {
        return proxy == args[0] ? Boolean.TRUE : Boolean.FALSE;
      }
      if ("hashCode".equals(name) && args == null) {
        return new Integer(System.identityHashCode(proxy));
      }
      if ("toString".equals(name) && args == null) {
        return "stub " + method.getDeclaringClass().getName();
      }
      Class returnType = method.getReturnType();
      if (returnType.isInterface()) {
        return stub(returnType);
      }
      return null;
    }
  }

  static Object stub(final Class type) {
    return Proxy.newProxyInstance(JMSSinkTest.class.getClassLoader(),
                                  new Class[] { type }, new StubHandler());
  }

  /**
   * Stands in for an attacker controlled LDAP server: records whether any
   * client connected to it, then drops the connection.
   */
  private static final class FakeLdapServer extends Thread {
    private final ServerSocket serverSocket;
    private volatile boolean contacted;

    FakeLdapServer() throws IOException {
      serverSocket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
      serverSocket.setSoTimeout(30000);
      setDaemon(true);
    }

    String url(final String dn) {
      return "ldap://127.0.0.1:" + serverSocket.getLocalPort() + "/" + dn;
    }

    public void run() {
      try {
        Socket socket = serverSocket.accept();
        contacted = true;
        socket.close();
      } catch (IOException e) {
        // socket closed or timed out: nobody connected
      }
    }

    /**
     * Stops the server and reports whether a client connected to it.
     */
    boolean shutdown() throws Exception {
      serverSocket.close();
      join(5000);
      return contacted;
    }
  }
}
