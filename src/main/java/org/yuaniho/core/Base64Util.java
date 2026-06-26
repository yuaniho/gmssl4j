package org.yuaniho.core;

import java.util.Arrays;

/**
 * GmSSL base64 util
 */
public final class Base64Util {
    private static final int LINE_LENGTH = 64;

    private Base64Util() {}

    /**
     * calculate size of the base64 encoded data
     *
     * @param len the input data length
     * @return the base64 encoded size
     * @throws GmSSLException if the input length is invalid
     */
    public static int encodedSize(int len) {
        checkLength(len);
        return checkedSize(((long) len + 2) / 3 * 4);
    }

    /**
     * calculate size of the base64 encoded data with line breaks
     *
     * @param len the input data length
     * @return the base64 encoded size with line breaks
     * @throws GmSSLException if the input length is invalid
     */
    public static int encodedSizeWithLineBreaks(int len) {
        int encodedSize = encodedSize(len);

        if (encodedSize == 0) {
            return 0;
        }

        int lines = (encodedSize + LINE_LENGTH - 1) / LINE_LENGTH;
        return checkedSize((long) encodedSize + lines);
    }

    /**
     * calculate the max size of decoded base64 data
     *
     * @param len the base64 input length
     * @return the max size of decoded base64 data
     * @throws GmSSLException if the input length is invalid
     */
    public static int decodedMaxSize(int len) {
        checkLength(len);
        return checkedSize(((long) len + 3) / 4 * 3);
    }

    /**
     * encode the given byte array into a base64 string
     *
     * @param data the input byte array
     * @return the base64 string
     * @throws GmSSLException if the input data is null
     */
    public static String encode(byte[] data) {
        if (data == null) {
            throw new GmSSLException("Null base64 input");
        }
        return java.util.Base64.getEncoder().encodeToString(data);
    }

    /**
     * encode the specified range of the byte array into a base64 string
     *
     * @param data the input byte array
     * @param offset the start offset in the input array
     * @param length the number of bytes to encode
     * @return the base64 string of specified range
     * @throws GmSSLException if the input range is invalid
     */
    public static String encode(byte[] data, int offset, int length) {
        Bytes.checkRange(data, offset, length);
        return encode(Arrays.copyOfRange(data, offset, offset + length));
    }

    /**
     * encode the given byte array into a base64 string with line breaks
     *
     * @param data the input byte array
     * @return the base64 string with line breaks
     * @throws GmSSLException if the input data is null
     */
    public static String encodeWithLineBreaks(byte[] data) {
        if (data == null) {
            throw new GmSSLException("Null base64 input");
        }
        return encodeWithLineBreaks(data, 0, data.length);
    }

    /**
     * encode the specified range of the byte array into a base64 string with line breaks
     *
     * @param data the input byte array
     * @param offset the start offset in the input array
     * @param length the number of bytes to encode
     * @return the base64 string with line breaks of specified range
     * @throws GmSSLException if the input range is invalid
     */
    public static String encodeWithLineBreaks(byte[] data, int offset, int length) {
        Bytes.checkRange(data, offset, length);

        String encoded = encode(data, offset, length);

        if (encoded.isEmpty()) {
            return encoded;
        }

        StringBuilder sb = new StringBuilder(encodedSizeWithLineBreaks(length));
        for (int i = 0; i < encoded.length(); i += LINE_LENGTH) {
            int end = Math.min(i + LINE_LENGTH, encoded.length());
            sb.append(encoded, i, end);
            sb.append('\n');
        }
        return sb.toString();
    }

    /**
     * decode a base64 string into a byte array
     *
     * @param base64 the base64 string
     * @return the decoded byte array
     * @throws GmSSLException if the input base64 string is null or invalid
     */
    public static byte[] decode(String base64) {
        if (base64 == null) {
            throw new GmSSLException("Null base64 string");
        }
        return decodeCleaned(clean(base64));
    }

    /**
     * decode a base64 byte array into a byte array
     *
     * @param base64 the base64 byte array
     * @return the decoded byte array
     * @throws GmSSLException if the input base64 byte array is null or invalid
     */
    public static byte[] decode(byte[] base64) {
        if (base64 == null) {
            throw new GmSSLException("Null base64 input");
        }
        return decode(base64, 0, base64.length);
    }

    /**
     * decode the specified range of the base64 byte array into a byte array
     *
     * @param base64 the base64 byte array
     * @param offset the start offset in the input array
     * @param length the number of bytes to decode
     * @return the decoded byte array
     * @throws GmSSLException if the input range is invalid or the base64 data is invalid
     */
    public static byte[] decode(byte[] base64, int offset, int length) {
        Bytes.checkRange(base64, offset, length);

        byte[] cleaned = clean(base64, offset, length);
        return decodeCleaned(cleaned);
    }

    private static byte[] decodeCleaned(byte[] cleaned) {
        if ((cleaned.length & 3) != 0) {
            throw new GmSSLException("Invalid base64 data");
        }
        try {
            return java.util.Base64.getDecoder().decode(cleaned);
        } catch (IllegalArgumentException e) {
            throw new GmSSLException("Invalid base64 data", e);
        }
    }

    private static byte[] clean(String base64) {
        byte[] cleaned = new byte[base64.length()];
        int len = 0;

        for (int i = 0; i < base64.length(); i++) {
            char c = base64.charAt(i);

            if (c > 0x7f) {
                throw new GmSSLException("Invalid base64 data");
            }
            if (isBase64Char(c)) {
                cleaned[len++] = (byte) c;
            } else if (!isWhiteSpace(c)) {
                throw new GmSSLException("Invalid base64 data");
            }
        }

        return Arrays.copyOf(cleaned, len);
    }

    private static byte[] clean(byte[] base64, int offset, int length) {
        byte[] cleaned = new byte[length];
        int len = 0;

        for (int i = 0; i < length; i++) {
            int c = base64[offset + i] & 0xff;

            if (isBase64Char(c)) {
                cleaned[len++] = (byte) c;
            } else if (!isWhiteSpace(c)) {
                throw new GmSSLException("Invalid base64 data");
            }
        }

        return Arrays.copyOf(cleaned, len);
    }

    private static boolean isBase64Char(int c) {
        return ('A' <= c && c <= 'Z')
                || ('a' <= c && c <= 'z')
                || ('0' <= c && c <= '9')
                || c == '+'
                || c == '/'
                || c == '=';
    }

    private static boolean isWhiteSpace(int c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    }

    private static void checkLength(int len) {
        if (len < 0) {
            throw new GmSSLException("Invalid base64 length");
        }
    }

    private static int checkedSize(long size) {
        if (size > Integer.MAX_VALUE) {
            throw new GmSSLException("Base64 data too large");
        }
        return (int) size;
    }
}
