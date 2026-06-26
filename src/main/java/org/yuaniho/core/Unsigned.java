package org.yuaniho.core;

/**
 * GmSSL unsigned type util
 */
public final class Unsigned {
    private Unsigned() {}

    /**
     * convert a signed byte to unsigned 8-bit integer
     *
     * @param v the signed byte value
     * @return the unsigned value in range 0-255
     */
    public static int uint8(byte v) {
        return v & 0xFF;
    }

    /**
     * convert a signed short to unsigned 16-bit integer
     *
     * @param v the signed short value
     * @return the unsigned value in range 0-65535
     */
    public static int uint16(short v) {
        return v & 0xFFFF;
    }

    /**
     * convert a signed integer to unsigned 16-bit integer
     *
     * @param v the signed int value
     * @return the unsigned value in range 0-255
     */
    public static int uint16(int v) {
        return v & 0xFFFF;
    }

    /**
     * convert a signed int to unsigned 32-bit Long
     *
     * @param v the signed int value
     * @return the unsigned value in range 0-2^32-1
     */
    public static long uint32(int v) {
        return v & 0xFFFFFFFFL;
    }

    /**
     * check whether the given value is in the unsigned 8-bit range.
     *
     * @param v the value to check
     * @return the input value if it is in range 0-255
     * @throws GmSSLException if the value is outside the uint8 range
     */
    public static int checkUint8(int v) {
        if(v < 0 || v > 0xFF)
            throw new GmSSLException("uint8 out of range: " + v);
        return v;
    }

    /**
     * check whether the given value is in the unsigned 16-bit range.
     *
     * @param v the value to check
     * @return the input value if it is in range 0-65535
     * @throws GmSSLException if the value is outside the uint16 range
     */
    public static int checkUint16(int v) {
        if (v < 0 || v > 0xffff) {
            throw new GmSSLException("uint16 out of range: " + v);
        }
        return v;
    }

    /**
     * check whether the given value is in the unsigned 32-bit range.
     *
     * @param v the value to check
     * @return the input value if it is in range 0-2^32-1
     * @throws GmSSLException if the value is outside the uint32 range
     */
    public static long checkUint32(long v) {
        if (v < 0 || v > 0xffffffffL) {
            throw new GmSSLException("uint32 out of range: " + v);
        }
        return v;
    }

    /**
     * Compares two {@code int} values numerically treating the values
     * as unsigned.
     *
     * @param  a the first {@code int} to compare
     * @param  b the second {@code int} to compare
     * @return the value {@code 0} if {@code x == y}; a value less
     *         than {@code 0} if {@code x < y} as unsigned values; and
     *         a value greater than {@code 0} if {@code x > y} as
     *         unsigned values
     * @since 1.8
     */
    public static int compareUint32(int a, int b) {
        return Integer.compareUnsigned(a, b);
    }

    /**
     * Compares two {@code long} values numerically treating the values
     * as unsigned.
     *
     * @param  a the first {@code long} to compare
     * @param  b the second {@code long} to compare
     * @return the value {@code 0} if {@code x == y}; a value less
     *         than {@code 0} if {@code x < y} as unsigned values; and
     *         a value greater than {@code 0} if {@code x > y} as
     *         unsigned values
     * @since 1.8
     */
    public static int compareUint64(long a, long b) {
        return Long.compareUnsigned(a, b);
    }

    /**
     * Returns the unsigned quotient of dividing the first argument by
     * the second where each argument and the result is interpreted as
     * an unsigned value.
     *
     * <p>Note that in two's complement arithmetic, the three other
     * basic arithmetic operations of add, subtract, and multiply are
     * bit-wise identical if the two operands are regarded as both
     * being signed or both being unsigned.  Therefore separate {@code
     * addUnsigned}, etc. methods are not provided.
     *
     * @param a the value to be divided
     * @param b the value doing the dividing
     * @return the unsigned quotient of the first argument divided by
     * the second argument {@code a/b}
     * @since 1.8
     */
    public static long divideUint64(long a, long b) {
        return Long.divideUnsigned(a, b);
    }

    /**
     * Returns the unsigned remainder from dividing the first argument
     * by the second where each argument and the result is interpreted
     * as an unsigned value.
     *
     * @param a the value to be divided
     * @param b the value doing the dividing
     * @return the unsigned remainder of the first argument divided by
     * the second argument {@code a%b}
     * @since 1.8
     */
    public static long remainUint64(long a, long b) {
        return Long.remainderUnsigned(a, b);
    }

    /**
     * convert an unsigned long to string
     *
     * @param v the value to convert
     * @return a string object
     */
    public static String uint64ToString(long v) {
        return Long.toUnsignedString(v);
    }
}
