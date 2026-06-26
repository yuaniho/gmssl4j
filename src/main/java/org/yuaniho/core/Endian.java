package org.yuaniho.core;

import static org.yuaniho.core.Unsigned.*;

/**
 * GmSSL endian util
 */
public final class Endian {
    private Endian() {}

    /**
     * conver a byte array into a big-endian unsigned 16-bit integer value
     *
     * @param b the input byte array
     * @param off the start offset
     * @return the unsigned 16-bit value
     * @throws GmSSLException if the range is invalid
     */
    public static int getUint16BE(byte[] b, int off) {
        checkRange(b, off, 2);
        return ((b[off] & 0xff) << 8)
                |  (b[off + 1] & 0xff);
    }

    /**
     * convert an unsigned 16-bit integer value into a big-endian byte array
     *
     * @param b the output byte array
     * @param off the start offset in the output byte array
     * @param v the unsigned 16-bit integer value
     * @throws GmSSLException if the value is outside uint16 range or the output range is invalid
     */
    public static void putUint16BE(byte[] b, int off, int v) {
        checkUint16(v);
        checkRange(b, off, 2);
        b[off] = (byte) (v >>> 8);
        b[off + 1] = (byte) v;
    }

    /**
     * conver a byte array into a big-endian unsigned 32-bit integer value
     *
     * @param b the input byte array
     * @param off the start offset
     * @return the unsigned 32-bit value
     * @throws GmSSLException if the range is invalid
     */
    public static int getUint32BE(byte[] b, int off) {
        checkRange(b, off, 4);
        return ((b[off] & 0xff) << 24)
                | ((b[off + 1] & 0xff) << 16)
                | ((b[off + 2] & 0xff) << 8)
                |  (b[off + 3] & 0xff);
    }

    /**
     * convert an unsigned 32-bit integer value into a big-endian byte array
     *
     * @param b the output byte array
     * @param off the start offset in the output byte array
     * @param v the unsigned 32-bit integer value
     * @throws GmSSLException if the value is outside uint16 range or the output range is invalid
     */
    public static void putUint32BE(byte[] b, int off, int v) {
        checkRange(b, off, 4);
        b[off]     = (byte) (v >>> 24);
        b[off + 1] = (byte) (v >>> 16);
        b[off + 2] = (byte) (v >>> 8);
        b[off + 3] = (byte) v;
    }

    /**
     * conver a byte array into a big-endian unsigned 64-bit long value
     *
     * @param b the input byte array
     * @param off the start offset
     * @return the unsigned 64-bit value
     * @throws GmSSLException if the range is invalid
     */
    public static long getUint64BE(byte[] b, int off) {
        checkRange(b, off, 8);
        return ((long) getUint32BE(b, off) << 32)
                | (getUint32BE(b, off + 4) & 0xffffffffL);
    }

    /**
     * convert an unsigned 64-bit long value into a big-endian byte array
     *
     * @param b the output byte array
     * @param off the start offset in the output byte array
     * @param v the unsigned 64-bit integer value
     * @throws GmSSLException if the value is outside uint16 range or the output range is invalid
     */
    public static void putUint64BE(byte[] b, int off, long v) {
        checkRange(b, off, 8);
        putUint32BE(b, off, (int) (v >>> 32));
        putUint32BE(b, off + 4, (int) v);
    }

    public static long getLongBE(byte[] input, int offset) {
        return ((long) (input[offset] & 0xff) << 56)
                | ((long) (input[offset + 1] & 0xff) << 48)
                | ((long) (input[offset + 2] & 0xff) << 40)
                | ((long) (input[offset + 3] & 0xff) << 32)
                | ((long) (input[offset + 4] & 0xff) << 24)
                | ((long) (input[offset + 5] & 0xff) << 16)
                | ((long) (input[offset + 6] & 0xff) << 8)
                | (input[offset + 7] & 0xffL);
    }

    public static void putLongBE(byte[] output, int offset, long value) {
        output[offset] = (byte) (value >>> 56);
        output[offset + 1] = (byte) (value >>> 48);
        output[offset + 2] = (byte) (value >>> 40);
        output[offset + 3] = (byte) (value >>> 32);
        output[offset + 4] = (byte) (value >>> 24);
        output[offset + 5] = (byte) (value >>> 16);
        output[offset + 6] = (byte) (value >>> 8);
        output[offset + 7] = (byte) value;
    }

    public static long getLongLE(byte[] input, int offset) {
        return ((long) input[offset] & 0xff)
                | (((long) input[offset + 1] & 0xff) << 8)
                | (((long) input[offset + 2] & 0xff) << 16)
                | (((long) input[offset + 3] & 0xff) << 24)
                | (((long) input[offset + 4] & 0xff) << 32)
                | (((long) input[offset + 5] & 0xff) << 40)
                | (((long) input[offset + 6] & 0xff) << 48)
                | (((long) input[offset + 7] & 0xff) << 56);
    }

    public static void putLongLE(byte[] output, int offset, long value) {
        output[offset] = (byte) value;
        output[offset + 1] = (byte) (value >>> 8);
        output[offset + 2] = (byte) (value >>> 16);
        output[offset + 3] = (byte) (value >>> 24);
        output[offset + 4] = (byte) (value >>> 32);
        output[offset + 5] = (byte) (value >>> 40);
        output[offset + 6] = (byte) (value >>> 48);
        output[offset + 7] = (byte) (value >>> 56);
    }

    /**
     * conver a byte array into a little-endian unsigned 32-bit integer value
     *
     * @param b the input byte array
     * @param off the start offset
     * @return the unsigned 32-bit value
     * @throws GmSSLException if the range is invalid
     */
    public static int getUint32LE(byte[] b, int off) {
        checkRange(b, off, 4);
        return  (b[off] & 0xff)
                | ((b[off + 1] & 0xff) << 8)
                | ((b[off + 2] & 0xff) << 16)
                | ((b[off + 3] & 0xff) << 24);
    }

    /**
     * convert an unsigned 32-bit integer value into a little-endian byte array
     *
     * @param b the output byte array
     * @param off the start offset in the output byte array
     * @param v the unsigned 32-bit integer value
     * @throws GmSSLException if the value is outside uint16 range or the output range is invalid
     */
    public static void putUint32LE(byte[] b, int off, int v) {
        checkRange(b, off, 4);
        b[off] = (byte) v;
        b[off + 1] = (byte) (v >>> 8);
        b[off + 2] = (byte) (v >>> 16);
        b[off + 3] = (byte) (v >>> 24);
    }

    /**
     * check whether the specified byte array range is valid.
     *
     * @param b the byte array
     * @param off the start offset
     * @param len the number of bytes in the range
     * @throws GmSSLException if the array is null or the range is invalid
     */
    static void checkRange(byte[] b, int off, int len) {
        if (b == null || off < 0 || len < 0 || off > b.length - len) {
            throw new GmSSLException("Invalid byte range");
        }
    }
}
