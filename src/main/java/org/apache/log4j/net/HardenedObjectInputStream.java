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

import java.io.IOException;
import java.io.InputStream;
import java.io.InvalidClassException;
import java.io.InvalidObjectException;
import java.io.ObjectInputStream;
import java.io.ObjectStreamClass;
import java.util.ArrayList;
import java.util.Collection;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

/**
 * HardenedObjectInputStream restricts the set of classes that can be
 * deserialized to a set of explicitly whitelisted classes. This prevents
 * certain type of attacks from being successful.
 * 
 * <p>
 * It is assumed that classes in the "java.lang" and "java.util" packages are
 * always authorized.
 * </p>
 * 
 * @author Ceki G&uuml;lc&uuml;
 * @since 1.2.18
 * 
 *        === Copied from the logback project with permission ==
 */
public class HardenedObjectInputStream extends ObjectInputStream {

	static final String ARRAY_CLASS_PREFIX = "[L";
	final List whitelistedClassNames;
	final static String[] JAVA_PACKAGES = new String[] { "java.lang", "java.util", ARRAY_CLASS_PREFIX + "java.lang" };

	/**
	 * Maximum number of Map/Collection/Map.Entry instances allowed during
	 * deserialization of a single object graph. This mitigates CVE-2023-26464
	 * where deeply nested hash-based collections cause exponential hashCode()
	 * computation.
	 *
	 * With N collection objects, the worst-case hashCode cost is O(2^(N/2)).
	 * A limit of 32 bounds this to O(2^16) = ~65K operations.
	 * A normal LoggingEvent has 1-2 collections (MDC Hashtable, properties).
	 */
	static final int MAX_COLLECTION_COUNT = 32;

	/**
	 * Maximum unfolded size of a single Map, Collection or Map.Entry read from
	 * the stream: the number of nested elements its hashCode() visits, an
	 * element referenced several times being counted once per reference.
	 * Repeated references to the same nested collection reach an exponential
	 * hashCode() cost with only a handful of collections, below
	 * {@link #MAX_COLLECTION_COUNT}; this bounds every collection to the same
	 * ~65K operations.
	 */
	static final int MAX_COLLECTION_WEIGHT = 1 << 16;

	private static final Integer ONE = new Integer(1);

	private int collectionCount = 0;

	/**
	 * Unfolded size of the collections sized during the current top-level
	 * read, keyed by identity.
	 */
	private final Map collectionWeights = new IdentityHashMap();

	public HardenedObjectInputStream(InputStream in, String[] whilelist) throws IOException {
		super(in);
		enableResolveObject(true);

		this.whitelistedClassNames = new ArrayList();
		if (whilelist != null) {
			for (int i = 0; i < whilelist.length; i++) {
				this.whitelistedClassNames.add(whilelist[i]);
			}
		}
	}

	public HardenedObjectInputStream(InputStream in, List whitelist) throws IOException {
		super(in);
		enableResolveObject(true);

		this.whitelistedClassNames = new ArrayList();
		this.whitelistedClassNames.addAll(whitelist);
	}

	protected Class resolveClass(ObjectStreamClass anObjectStreamClass) throws IOException, ClassNotFoundException {

		String incomingClassName = anObjectStreamClass.getName();

		if (!isWhitelisted(incomingClassName)) {
			throw new InvalidClassException("Unauthorized deserialization attempt", incomingClassName);
		}

		return super.resolveClass(anObjectStreamClass);
	}

	private boolean isWhitelisted(String incomingClassName) {
		for (int i = 0; i < JAVA_PACKAGES.length; i++) {
			if (incomingClassName.startsWith(JAVA_PACKAGES[i]))
				return true;
		}
		for (int i = 0; i < whitelistedClassNames.size(); i++) {
			String whiteListed = (String) whitelistedClassNames.get(i);
			if (incomingClassName.equals(whiteListed))
				return true;
		}
		return false;
	}

	/**
	 * Reads an object from the stream, resetting the collection counter
	 * so that each top-level readObject call gets its own budget.
	 * Callers should use this instead of {@link #readObject()} directly
	 * when reading multiple objects from the same stream.
	 */
	public Object readAdaptedObject() throws IOException, ClassNotFoundException {
		collectionCount = 0;
		collectionWeights.clear();
		return readObject();
	}

	/**
	 * Counts and sizes Map, Collection and Map.Entry instances during
	 * deserialization to prevent CVE-2023-26464: deeply nested hash-based
	 * collections cause exponential hashCode() computation during
	 * deserialization. Each one is checked as soon as it has been read, before
	 * an enclosing hash-based collection computes its hashCode().
	 */
	protected Object resolveObject(Object obj) throws IOException {
		if (isCollection(obj)) {
			collectionCount++;
			if (collectionCount > MAX_COLLECTION_COUNT) {
				throw new InvalidObjectException(
					"Exceeded maximum number of collection objects during deserialization: "
					+ MAX_COLLECTION_COUNT
					+ ". Possible CVE-2023-26464 attack via nested collections.");
			}
			// obj has now been read in full: drop any partial size recorded
			// while it was still being read (reference cycle) and size it again
			collectionWeights.remove(obj);
			weigh(obj, 0);
		}
		return super.resolveObject(obj);
	}

	/**
	 * Maps, collections and map entries hash their contents, so nesting them
	 * is what makes hashCode() expensive.
	 */
	private static boolean isCollection(Object obj) {
		return obj instanceof Map || obj instanceof Collection || obj instanceof Map.Entry;
	}

	/**
	 * Returns the unfolded size of obj, rejecting it when it exceeds
	 * {@link #MAX_COLLECTION_WEIGHT}. Collections read during the current
	 * top-level read were sized when they were resolved; a collection read
	 * earlier on the same stream is sized here, following at most
	 * {@link #MAX_COLLECTION_COUNT} levels of nesting.
	 */
	private int weigh(Object obj, int depth) throws InvalidObjectException {
		if (!isCollection(obj)) {
			return 1;
		}
		Integer known = (Integer) collectionWeights.get(obj);
		if (known != null) {
			return known.intValue();
		}
		if (depth > MAX_COLLECTION_COUNT) {
			throw new InvalidObjectException(
				"Exceeded maximum nesting depth of collection objects during deserialization: "
				+ MAX_COLLECTION_COUNT
				+ ". Possible CVE-2023-26464 attack via nested collections.");
		}
		// a reference cycle back to obj counts it once
		collectionWeights.put(obj, ONE);
		int weight = 1;
		try {
			if (obj instanceof Map) {
				Iterator entries = ((Map) obj).entrySet().iterator();
				while (entries.hasNext()) {
					Map.Entry entry = (Map.Entry) entries.next();
					weight = addWeight(weight, entry.getKey(), depth);
					weight = addWeight(weight, entry.getValue(), depth);
				}
			} else if (obj instanceof Collection) {
				Iterator elements = ((Collection) obj).iterator();
				while (elements.hasNext()) {
					weight = addWeight(weight, elements.next(), depth);
				}
			} else {
				Map.Entry entry = (Map.Entry) obj;
				weight = addWeight(weight, entry.getKey(), depth);
				weight = addWeight(weight, entry.getValue(), depth);
			}
		} catch (RuntimeException e) {
			// obj is still being read (reference cycle back to an enclosing
			// object): keep the size of what it holds so far
		}
		collectionWeights.put(obj, new Integer(weight));
		return weight;
	}

	private int addWeight(int weight, Object element, int depth) throws InvalidObjectException {
		int total = weight + weigh(element, depth + 1);
		if (total > MAX_COLLECTION_WEIGHT) {
			throw new InvalidObjectException(
				"Exceeded maximum size of nested collection objects during deserialization: "
				+ MAX_COLLECTION_WEIGHT
				+ ". Possible CVE-2023-26464 attack via nested collections.");
		}
		return total;
	}

	protected void addToWhitelist(List additionalAuthorizedClasses) {
		whitelistedClassNames.addAll(additionalAuthorizedClasses);
	}
}