package org.yuaniho.asn1;

import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.GmSSLException;

import static org.yuaniho.asn1.Asn1Tag.*;

/**
 * DER ENUMERATED encoder and decoder, this util only accepts nonnegative integer
 */
public final class Asn1Enumerated {
    private Asn1Enumerated() {}

    /**
     * calculate size of DER ENUMERATED from a int value.
     *
     * @param value the value
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value less then 0
     */
    public static int encodedSize(int value) {
        if (value < 0) {
            throw new GmSSLException("Negative ENUMERATED not supported");
        }

        int valueLen = valueLength(value);
        boolean needLeadingZero = ((value >>> ((valueLen - 1) * 8)) & 0x80) != 0;

        return Asn1Der.tlvSize(valueLen + (needLeadingZero ? 1 : 0));
    }

    /**
     * calculate size of DER ENUMERATED from a int value if it is present.
     *
     * @param value the value, or null if the field is absent
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value less then 0
     */
    public static int encodedSizeIfPresent(Integer value) {
        if (value == null) {
            return 0;
        }
        return encodedSize(value);
    }

    /**
     * write DER ENUMERATED value into a byte array.
     *
     * @param value the DER ENUMERATED value
     * @param out the output writer
     * @throws GmSSLException if the value less then 0
     */
    public static void write(int value, ByteWriter out) {
        if (value < 0) {
            throw new GmSSLException("Negative ENUMERATED not supported");
        }

        byte[] buf = new byte[4];
        buf[0] = (byte) (value >>> 24);
        buf[1] = (byte) (value >>> 16);
        buf[2] = (byte) (value >>> 8);
        buf[3] = (byte) value;

        int off = 0;
        while (off < 3 && buf[off] == 0) {
            off++;
        }

        int valueLen = 4 - off;
        boolean needLeadingZero = (buf[off] & 0x80) != 0;

        Asn1Der.writeHeader(ASN1_TAG_ENUMERATED, valueLen + (needLeadingZero ? 1 : 0), out);

        if (needLeadingZero) {
            out.writeUint8(0x00);
        }
        out.writeBytes(buf, off, valueLen);
    }

    /**
     * write DER ENUMERATED value into a byte array if it is present.
     *
     * @param value the DER ENUMERATED value, or null if the field is absent
     * @param out the output writer
     * @throws GmSSLException if the value less then 0
     */
    public static void writeIfPresent(Integer value, ByteWriter out) {
        if (value == null) {
            return;
        }
        write(value, out);
    }

    /**
     * read DER ENUMERATED from a byte array.
     * <p></p>
     * notes that, this method forces the reader's internal pointer to advance
     *
     * @param in input reader
     * @return the DER ENUMERATED, a int value
     */
    public static int read(ByteReader in) {
        long header = Asn1Der.readHeader(in);

        if (Asn1DerHeader.tag(header) != ASN1_TAG_ENUMERATED) {
            throw new GmSSLException("Expected ENUMERATED");
        }

        int len = Asn1DerHeader.length(header);

        if (len <= 0) {
            throw new GmSSLException("Invalid ENUMERATED length");
        }

        int first = in.peekUint8();

        if ((first & 0x80) != 0) {
            throw new GmSSLException("Negative ENUMERATED not supported");
        }

        byte[] value = in.readBytes(len);

        if (value.length > 1 && value[0] == 0x00) {
            if ((value[1] & 0x80) == 0) {
                throw new GmSSLException("Non-minimal ENUMERATED encoding");
            }
            value = java.util.Arrays.copyOfRange(value, 1, value.length);
        }

        if (value.length > 4) {
            throw new GmSSLException("ENUMERATED too large");
        }

        long ret = 0;
        for (byte b : value) {
            ret = (ret << 8) | (b & 0xffL);
        }

        if (ret > Integer.MAX_VALUE) {
            throw new GmSSLException("ENUMERATED overflow");
        }

        return (int) ret;
    }

    /**
     * read DER ENUMERATED from a byte array if it is present.
     *
     * @param in input reader
     * @return the DER ENUMERATED, or null if ENUMERATED is not present
     */
    public static Integer readIfPresent(ByteReader in) {
        if (!in.hasRemaining() || in.peekUint8() != ASN1_TAG_ENUMERATED) {
            return null;
        }
        return read(in);
    }

    private static int valueLength(int value) {
        if (value <= 0xff) return 1;
        if (value <= 0xffff) return 2;
        if (value <= 0xffffff) return 3;
        return 4;
    }
}
