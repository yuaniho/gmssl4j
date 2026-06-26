package org.yuaniho.core;

/**
 * GmSSL zero copy class, used to pack a byte range into a long value
 * <p>
 * the high 32 bits store the offset, the low 32 bits store the length
 */
public final class ZeroCopyRange {
    private ZeroCopyRange() {}

    /**
     * pack an offset and a length into a single long value
     * <p>
     * the high 32 bits store the offset, and the low 32 bits store the length
     *
     * @param offset the start offset of the range
     * @param length the length of the range
     * @return a long value of the packed range
     * @throws GmSSLException if offset or length is negative
     */
    public static long pack(int offset, int length) {
        if (offset < 0 || length < 0) {
            throw new GmSSLException("Invalid range");
        }
        return ((long) offset << 32) | (length & 0xffffffffL);
    }

    /**
     * extract the offset from a packed range
     *
     * @param range the packed range value
     * @return the offset stored in the high 32 bits
     */
    public static int offset(long range) {
        return (int) (range >>> 32);
    }

    /**
     * extract the length from a packed range
     *
     * @param range the packed range value
     * @return the length stored in the low 32 bits
     */
    public static int length(long range) {
        return (int) range;
    }
}
