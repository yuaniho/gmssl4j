package org.yuaniho.asn1;

import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.GmSSLException;

import static org.yuaniho.asn1.Asn1Tag.*;

/**
 * DER NULL encoder and decoder
 */
public final class Asn1Null {
    private Asn1Null() {}

    /**
     * get the encoding length of DER NULL
     * @return the length
     */
    public static int encodedSize() {
        return 2;
    }

    /**
     * get the encoding length of DER NULL if it is present
     *
     * @param present true if the NULL field is present
     * @return the length
     */
    public static int encodedSizeIfPresent(boolean present) {
        return present ? encodedSize() : 0;
    }

    /**
     * encode a NULL value into DER NULL and write it to output.
     *
     * @param out the output writer
     */
    public static void write(ByteWriter out) {
        out.writeUint8(ASN1_TAG_NULL);
        out.writeUint8(0x00);
    }

    /**
     * encode a NULL value into DER NULL and write it to output if it is present.
     *
     * @param present true if the NULL field is present
     * @param out the output writer
     */
    public static void writeIfPresent(boolean present, ByteWriter out) {
        if (!present) {
            return;
        }
        write(out);
    }

    /**
     * read a DER NULL from input.
     * <p>
     *     note that this method forces the reader's internal pointer to advance
     * </p>
     * @param in the input reader
     * @throws GmSSLException if the next ASN.1 value is not DER NULL
     */
    public static void read(ByteReader in) {
        long header = Asn1Der.readHeader(in);

        if (Asn1DerHeader.tag(header) != ASN1_TAG_NULL) {
            throw new GmSSLException("Expected NULL");
        }

        if (Asn1DerHeader.length(header) != 0) {
            throw new GmSSLException("Invalid NULL length");
        }
    }

    /**
     * read a DER NULL from input if it is present.
     *
     * @param in the input reader
     * @return true if a DER NULL is present and read, false otherwise
     * @throws GmSSLException if the next ASN.1 value is NULL but not valid DER NULL
     */
    public static boolean readIfPresent(ByteReader in) {
        if (!in.hasRemaining() || in.peekUint8() != ASN1_TAG_NULL) {
            return false;
        }
        read(in);
        return true;
    }
}
