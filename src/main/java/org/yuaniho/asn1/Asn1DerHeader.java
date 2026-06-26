package org.yuaniho.asn1;

import org.yuaniho.core.GmSSLException;

/**
 * DER header util
 */
public final class Asn1DerHeader {
    private Asn1DerHeader() {}

    /**
     * pack DER tag and value length into a single long
     * <p></p>
     * the high 32 bits store the tag, and the low 32 bits store the length
     *
     * @param tag DER tag
     * @param length DER value length
     * @return a long value of the packed tag and length
     * @throws GmSSLException if the tag outside the tag range or the length less the 0
     */
    public static long headerPack(int tag, int length) {
        if (tag < 0 || tag > 0xff) {
            throw new GmSSLException("Invalid ASN.1 tag");
        }
        if (length < 0) {
            throw new GmSSLException("Invalid ASN.1 length");
        }
        return ((long) tag << 32) | (length & 0xffffffffL);
    }

    /**
     * extract the tag from a packed long value
     *
     * @param header the packed long value
     * @return the tag stored in the high 32 bits
     */
    public static int tag(long header) {
        return (int) (header >>> 32);
    }

    /**
     * extract the length from a packed long value
     *
     * @param header the packed long value
     * @return the length stored in the low 32 bits
     */
    public static int length(long header) {
        return (int) header;
    }
}
