package org.yuaniho.core;

import java.util.HexFormat;

/**
 * GmSLL hex util
 */
public final class Hex {
    private static final HexFormat LOWER = HexFormat.of();
    private static final HexFormat UPPER = HexFormat.of().withUpperCase();

    private Hex() {}

    /**
     * encode the given byte array into a lowercase hex string
     *
     * @param data the input byte array
     * @return the lowercase hex string
     * @throws GmSSLException if the input data is null
     */
    public static String encode(byte[] data) {
        if (data == null) {
            throw new GmSSLException("Null data input");
        }
        return LOWER.formatHex(data);
    }

    /**
     * encode the specified range of the byte array into a lowercase hex string
     *
     * @param data the input byte array
     * @param offset the start offset in the input array
     * @param length the number of bytes to encode
     * @return the lowercase hex string of specified range
     * @throws GmSSLException if the input range is invalid
     */
    public static String encode(byte[] data, int offset, int length) {
        Bytes.checkRange(data, offset, length);
        return LOWER.formatHex(data, offset, offset + length);
    }

    /**
     * encode the given byte array into an uppercase hex string
     *
     * @param data the input byte array
     * @return the uppercase hex string
     * @throws GmSSLException if the input is null
     */
    public static String encodeUpper(byte[] data) {
        if (data == null) {
            throw new GmSSLException("Null hex input");
        }
        return UPPER.formatHex(data);
    }

    /**
     * decode a hex string into a byte array
     *
     * @param hex the hex string
     * @return the decoded byte array
     * @throws GmSSLException if the input hex string is null or not a valid hex string
     */
    public static byte[] decode(String hex) {
        if (hex == null) {
            throw new GmSSLException("Null hex string");
        }
        try {
            return LOWER.parseHex(hex);
        } catch (IllegalArgumentException e) {
            throw new GmSSLException("Invalid hex string", e);
        }
    }
}

