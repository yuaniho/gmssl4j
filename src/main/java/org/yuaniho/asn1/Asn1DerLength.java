package org.yuaniho.asn1;

import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.GmSSLException;

/**
 * DER length field util
 */
public final class Asn1DerLength {
    private Asn1DerLength() {}

    /**
     * calculate the size required to convert length field to byte array
     *
     * @param len the length
     * @return the size, an integer value
     */
    public static int sizeOf(int len) {
        if (len < 0) {
            throw new GmSSLException("Invalid DER length");
        }
        if (len < 128) return 1;
        if (len < 256) return 2;
        if (len < 65536) return 3;
        if (len < (1 << 24)) return 4;
        return 5;
    }

    /**
     * write the length fo DER value field to the byte array
     *
     * @param len the length of DER value field
     * @param out the output writer
     * @throws GmSSLException if the length is negative or the output buffer is too small
     */
    public static void write(int len, ByteWriter out) {
        if (len < 0) {
            throw new GmSSLException("Invalid DER length");
        }

        if (len < 128) {
            out.writeUint8(len);
            return;
        }

        int nbytes;
        if (len < 256) nbytes = 1;
        else if (len < 65536) nbytes = 2;
        else if (len < (1 << 24)) nbytes = 3;
        else nbytes = 4;

        out.writeUint8(0x80 | nbytes);

        for (int i = nbytes - 1; i >= 0; i--) {
            out.writeUint8((len >>> (8 * i)) & 0xff);
        }
    }

    /**
     * read the length of DER value field from DER length field
     *
     * @param in the input reader
     * @return the length of DER value field
     * @throws GmSSLException if the length is invalid, non-minimal, truncated, or too large
     */
    public static int read(ByteReader in) {
        int b = in.readUint8();

        if (b < 128) {
            return b;
        }

        int nbytes = b & 0x7f;

        if (nbytes < 1 || nbytes > 4) {
            throw new GmSSLException("Invalid DER length");
        }

        if (in.remaining() < nbytes) {
            throw new GmSSLException("Truncated DER length");
        }

        int first = in.peekUint8();

        if (nbytes == 1 && first < 0x80) {
            throw new GmSSLException("Non-minimal DER length");
        }
        if (nbytes > 1 && first == 0x00) {
            throw new GmSSLException("Non-minimal DER length");
        }

        int len = 0;
        for (int i = 0; i < nbytes; i++) {
            len = (len << 8) | in.readUint8();
        }

        if (in.remaining() < len) {
            throw new GmSSLException("Truncated DER value");
        }

        return len;
    }
}
