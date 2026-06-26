package org.yuaniho.core;

import java.util.Arrays;

/**
 * object identifier class
 */
public final class ObjectIdentifier {
    private static final int MAX_NODES = 32;

    private final int[] nodes;

    /**
     * create an object identifier from nodes.
     *
     * @param nodes the object identifier nodes
     * @throws GmSSLException if the nodes are invalid
     */
    private ObjectIdentifier(int[] nodes) {
        checkNodes(nodes);
        this.nodes = nodes.clone();
    }

    /**
     * create an object identifier from nodes.
     *
     * @param nodes the object identifier nodes
     * @return the object identifier
     * @throws GmSSLException if the nodes are invalid
     */
    public static ObjectIdentifier of(int... nodes) {
        return new ObjectIdentifier(nodes);
    }

    /**
     * create an object identifier from dotted string form.
     *
     * @param value the dotted string form
     * @return the object identifier
     * @throws GmSSLException if the dotted string form is invalid
     */
    public static ObjectIdentifier fromString(String value) {
        if (value == null || value.isEmpty()) {
            throw new GmSSLException("Invalid OID string");
        }

        int[] nodes = new int[MAX_NODES];
        int count = 0;
        int offset = 0;

        while (offset < value.length()) {
            if (count >= MAX_NODES) {
                throw new GmSSLException("Too many OID nodes");
            }

            int node = 0;
            int start = offset;

            while (offset < value.length() && value.charAt(offset) != '.') {
                char ch = value.charAt(offset);
                if (ch < '0' || ch > '9') {
                    throw new GmSSLException("Invalid OID string");
                }

                int digit = ch - '0';
                if (node > (Integer.MAX_VALUE - digit) / 10) {
                    throw new GmSSLException("OID node too large");
                }

                node = node * 10 + digit;
                offset++;
            }

            if (offset == start) {
                throw new GmSSLException("Invalid OID string");
            }

            nodes[count++] = node;

            if (offset == value.length()) {
                break;
            }

            offset++;
            if (offset == value.length()) {
                throw new GmSSLException("Invalid OID string");
            }
        }

        return new ObjectIdentifier(Arrays.copyOf(nodes, count));
    }

    /**
     * get the object identifier nodes.
     *
     * @return the object identifier nodes
     */
    public int[] nodes() {
        return nodes.clone();
    }

    /**
     * get the number of object identifier nodes.
     *
     * @return the number of object identifier nodes
     */
    public int nodeCount() {
        return nodes.length;
    }

    /**
     * get the object identifier node value at index.
     *
     * @param index the node index
     * @return the object identifier node value
     * @throws GmSSLException if index is out of range
     */
    public int nodeAt(int index) {
        if (index < 0 || index >= nodes.length) {
            throw new GmSSLException("OID node index out of range");
        }
        return nodes[index];
    }

    /**
     * check whether this object identifier starts with the prefix.
     *
     * @param prefix the object identifier prefix
     * @return true if this object identifier starts with prefix
     * @throws GmSSLException if prefix is null
     */
    public boolean startsWith(ObjectIdentifier prefix) {
        if (prefix == null) {
            throw new GmSSLException("Invalid OID prefix");
        }
        if (prefix.nodes.length > nodes.length) {
            return false;
        }
        for (int i = 0; i < prefix.nodes.length; i++) {
            if (nodes[i] != prefix.nodes[i]) {
                return false;
            }
        }
        return true;
    }

    /**
     * check the object identifier nodes.
     *
     * @param nodes the object identifier nodes
     * @throws GmSSLException if the nodes are invalid
     */
    private static void checkNodes(int[] nodes) {
        if (nodes == null || nodes.length < 2 || nodes.length > MAX_NODES) {
            throw new GmSSLException("Invalid OID nodes");
        }
        if (nodes[0] < 0 || nodes[0] > 2 || nodes[1] < 0) {
            throw new GmSSLException("Invalid OID nodes");
        }
        if (nodes[0] < 2 && nodes[1] > 39) {
            throw new GmSSLException("Invalid OID nodes");
        }

        for (int i = 2; i < nodes.length; i++) {
            if (nodes[i] < 0) {
                throw new GmSSLException("Invalid OID node");
            }
        }
    }

    /**
     * compare this object identifier with another object.
     *
     * @param obj the object to be compared
     * @return true if the object identifiers are equal
     */
    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }
        if (!(obj instanceof ObjectIdentifier other)) {
            return false;
        }
        return Arrays.equals(nodes, other.nodes);
    }

    /**
     * get the hash code of this object identifier.
     *
     * @return the hash code
     */
    @Override
    public int hashCode() {
        return Arrays.hashCode(nodes);
    }

    /**
     * convert this object identifier to dotted string form.
     *
     * @return the dotted string form
     */
    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < nodes.length; i++) {
            if (i > 0) sb.append('.');
            sb.append(nodes[i]);
        }
        return sb.toString();
    }
}
