package org.yuaniho.asn1;

import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.GmSSLException;
import static org.yuaniho.asn1.Asn1Tag.*;

/**
 * DER BOOLEAN encoder and decoder
 *
 */
public final class Asn1Boolean {
    private Asn1Boolean() {}

    /**
     * get EDR encoded size of BOOLEAN value
     *
     * @return the encoded size of DER BOOLEAN
     */
    public static int encodedSize() {
        return 3;
    }

    /**
     * get DER encoded size of BOOLEAN value if it is present
     *
     * @param value the boolean value, or null if the field is absent
     * @return the encoded size of DER BOOLEAN
     */
    public static int encodedSizeIfPresent(Boolean value) {
        if (value == null) {
            return 0;
        }
        return encodedSize();
    }

    /**
     * write DER BOOLEAN value into a byte array
     *
     * @param value the boolean value
     * @param out output writer
     */
    public static void write(boolean value, ByteWriter out) {
        out.writeUint8(ASN1_TAG_BOOLEAN);
        out.writeUint8(0x01);
        out.writeUint8(value ? 0xff : 0x00);
    }

    /**
     * write DER BOOLEAN value into a byte array if it is present
     *
     * @param value the boolean value, or null if the field is absent
     * @param out output writer
     */
    public static void writeIfPresent(Boolean value, ByteWriter out) {
        if (value == null) {
            return;
        }
        write(value, out);
    }

    /**
     * read DER BOOLEAN value from a byte reader
     *<p></p>
     * note that this method forces the reader's internal pointer to advance
     *
     * @param in input reader
     * @return the boolean value
     * @throws GmSSLException if the DER tag is not BOOLEAN, the length is invalid,
     * or the value is not a valid DER BOOLEAN value
     */
    public static boolean read(ByteReader in) {
        long header = Asn1Der.readHeader(in);

        if (Asn1DerHeader.tag(header) != ASN1_TAG_BOOLEAN) {
            throw new GmSSLException("Expected BOOLEAN");
        }

        if (Asn1DerHeader.length(header) != 1) {
            throw new GmSSLException("Invalid BOOLEAN length");
        }

        int v = in.readUint8();

        if (v == 0x00) return false;
        if (v == 0xff) return true;

        throw new GmSSLException("Invalid BOOLEAN value");
    }

    /**
     * read DER BOOLEAN value if it is present
     *
     * @param in input reader
     * @return the boolean value, or null if BOOLEAN is not present
     * @throws GmSSLException if the length is invalid, or the value is not a valid DER BOOLEAN value
     */
    public static Boolean readIfPresent(ByteReader in) {
        if (!in.hasRemaining() || in.peekUint8() != ASN1_TAG_BOOLEAN) {
            return null;
        }
        return read(in);
    }
}
