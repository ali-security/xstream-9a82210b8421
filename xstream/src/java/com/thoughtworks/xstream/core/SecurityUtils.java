/*
 * Copyright (C) 2021, 2022 XStream Committers.
 * All rights reserved.
 *
 * The software in this package is published under the terms of the BSD
 * style license a copy of which has been included with this distribution in
 * the LICENSE.txt file.
 *
 * Created on 21. September 2021 by Joerg Schaible
 */
package com.thoughtworks.xstream.core;

import java.util.ArrayList;
import java.util.Collection;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;

import com.thoughtworks.xstream.XStream;
import com.thoughtworks.xstream.converters.ConversionException;
import com.thoughtworks.xstream.converters.UnmarshallingContext;
import com.thoughtworks.xstream.security.InputManipulationException;


/**
 * Utility functions for security issues.
 *
 * @author J&ouml;rg Schaible
 * @since 1.4.19
 */
public class SecurityUtils {

    /**
     * Check the consumed time adding elements to collections or maps.
     * 
     * Every custom converter should call this method after an unmarshalled element has been added to a collection or
     * map. In case of an attack the operation will take too long, because the calculation of the hash code or the
     * comparison of the elements in the collection operate on recursive structures.  
     * 
     * @param context the unmarshalling context
     * @param start the timestamp just before the element was added to the collection or map
     * @since 1.4.19
     */
    public static void checkForCollectionDoSAttack(final UnmarshallingContext context, final long start) {
        final int diff = (int)((System.currentTimeMillis() - start) / 1000);
        if (diff > 0) {
            final Integer secondsUsed = (Integer)context.get(XStream.COLLECTION_UPDATE_SECONDS);
            if (secondsUsed != null) {
                final Integer limit = (Integer)context.get(XStream.COLLECTION_UPDATE_LIMIT);
                if (limit == null) {
                    throw new ConversionException("Missing limit for updating collections.");
                }
                final int seconds = secondsUsed.intValue() + diff;
                if (seconds > limit.intValue()) {
                    throw new InputManipulationException(
                        "Denial of Service attack assumed. Adding elements to collections or maps exceeds " + limit.intValue() + " seconds.");
                }
                context.put(XStream.COLLECTION_UPDATE_SECONDS, new Integer(seconds));
            }
        }
    }

    /**
     * Maximum number of redundant element visits a hash code calculation of a single element may cause.
     */
    private static final long MAX_REDUNDANT_HASH_VISITS = 1000000L;

    /**
     * Check the effort to calculate the hash code of an element before it is added to a hash based collection or map.
     *
     * The hash code of a collection or map is calculated from the hash codes of all its elements. If nested collections
     * or maps are shared by reference, the same element is visited multiple times and the effort grows exponentially
     * with the nesting depth. Such a single calculation cannot be interrupted by
     * {@link #checkForCollectionDoSAttack(UnmarshallingContext, long)}, therefore the shared structure is measured in
     * advance. Every custom converter should call this method before an unmarshalled element is used as key of a hash
     * based collection or map.
     *
     * @param context the unmarshalling context
     * @param item the element that is added as key into a hash based collection or map
     */
    public static void checkForHashCodeDoSAttack(final UnmarshallingContext context, final Object item) {
        if (!(item instanceof Collection || item instanceof Map)
            || context.get(XStream.COLLECTION_UPDATE_LIMIT) == null) {
            return;
        }
        // iterative post-order traversal, memorizing the expanded size of each container by identity
        final Map expandedSizes = new IdentityHashMap();
        final Object inProgress = new Object();
        final LinkedList stack = new LinkedList();
        stack.addFirst(item);
        long distinct = 0;
        while (!stack.isEmpty()) {
            final Object container = stack.getFirst();
            final Object state = expandedSizes.get(container);
            if (state == null) {
                expandedSizes.put(container, inProgress);
                for (final Iterator iter = children(container); iter.hasNext();) {
                    final Object child = iter.next();
                    if ((child instanceof Collection || child instanceof Map) && !expandedSizes.containsKey(child)) {
                        stack.addFirst(child);
                    }
                }
            } else {
                stack.removeFirst();
                if (state == inProgress) {
                    long size = 0;
                    for (final Iterator iter = children(container); iter.hasNext();) {
                        final Object child = iter.next();
                        ++distinct;
                        final Object childSize = child == container ? null : expandedSizes.get(child);
                        if (childSize instanceof Long) {
                            size += ((Long)childSize).longValue();
                        }
                        ++size;
                        if (size - distinct > MAX_REDUNDANT_HASH_VISITS) {
                            throw new InputManipulationException(
                                "Denial of Service attack assumed. Calculating the hash code of an element exceeds "
                                    + MAX_REDUNDANT_HASH_VISITS
                                    + " redundant visits of shared elements.");
                        }
                    }
                    expandedSizes.put(container, new Long(size));
                }
            }
        }
    }

    private static Iterator children(final Object container) {
        if (container instanceof Map) {
            final Map map = (Map)container;
            final List children = new ArrayList(map.size() * 2);
            for (final Iterator iter = map.entrySet().iterator(); iter.hasNext();) {
                final Map.Entry entry = (Map.Entry)iter.next();
                children.add(entry.getKey());
                children.add(entry.getValue());
            }
            return children.iterator();
        }
        return ((Collection)container).iterator();
    }
}
