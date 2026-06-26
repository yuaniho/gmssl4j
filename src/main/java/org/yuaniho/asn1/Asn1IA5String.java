package org.yuaniho.asn1;

import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.GmSSLException;

import java.nio.charset.StandardCharsets;

import static org.yuaniho.asn1.Asn1Tag.*;

/**
 * DER IA5String encoder and decoder
 */
public final class Asn1IA5String {
    private Asn1IA5String() {}

    /**
     * check whether the string is a valid IA5String.
     *
     * @param value the string
     * @return true if value is a valid non-empty IA5String
     */
    public static boolean isIA5String(String value) {
        if (value == null || value.isEmpty()) {
            return false;
        }

        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) > 0x7f) {
                return false;
            }
        }
        return true;
    }

    /**
     * check whether the byte array is a valid IA5String.
     *
     * @param value the byte array
     * @return true if value is a valid non-empty IA5String
     */
    public static boolean isIA5String(byte[] value) {
        if (value == null) {
            return false;
        }
        return isIA5String(value, 0, value.length);
    }

    /**
     * check whether the byte array range is a valid IA5String.
     *
     * @param value the byte array
     * @param offset the start offset
     * @param length the length
     * @return true if value is a valid non-empty IA5String
     */
    public static boolean isIA5String(byte[] value, int offset, int length) {
        if (value == null || offset < 0 || length <= 0 || offset > value.length - length) {
            return false;
        }

        for (int i = 0; i < length; i++) {
            if ((value[offset + i] & 0xff) > 0x7f) {
                return false;
            }
        }
        return true;
    }

    /**
     * calculate the total number of bytes required
     * after encoding a string into DER IA5String.
     *
     * @param value the IA5String value
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is null, empty, or invalid IA5String
     */
    public static int encodedSize(String value) {
        return Asn1Der.tlvSize(toIA5Bytes(value).length);
    }

    /**
     * calculate the total number of bytes required
     * after encoding bytes into DER IA5String.
     *
     * @param value the byte array containing IA5String data
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is null, empty, or invalid IA5String
     */
    public static int encodedSize(byte[] value) {
        if (value == null) {
            throw new GmSSLException("Invalid IA5String value");
        }
        return encodedSize(value, 0, value.length);
    }

    /**
     * calculate the total number of bytes required
     * after encoding bytes into DER IA5String.
     *
     * @param value the byte array containing IA5String data
     * @param offset the start offset
     * @param length the length
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value range is invalid or not IA5String
     */
    public static int encodedSize(byte[] value, int offset, int length) {
        checkIA5String(value, offset, length);
        return Asn1Der.tlvSize(length);
    }

    /**
     * calculate the total number of bytes required
     * after encoding a string into DER IA5String if it is present.
     *
     * @param value the IA5String value, or null if the field is absent
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is empty or invalid IA5String
     */
    public static int encodedSizeIfPresent(String value) {
        if (value == null) {
            return 0;
        }
        return encodedSize(value);
    }

    /**
     * calculate the total number of bytes required
     * after encoding bytes into DER IA5String if it is present.
     *
     * @param value the byte array containing IA5String data, or null if the field is absent
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is empty or invalid IA5String
     */
    public static int encodedSizeIfPresent(byte[] value) {
        if (value == null) {
            return 0;
        }
        return encodedSize(value);
    }

    /**
     * encode a string into DER IA5String and write it to output.
     *
     * @param value the IA5String value
     * @param out output writer
     * @throws GmSSLException if value is null, empty, or invalid IA5String
     */
    public static void write(String value, ByteWriter out) {
        write(toIA5Bytes(value), out);
    }

    /**
     * encode bytes into DER IA5String and write it to output.
     *
     * @param value the byte array containing IA5String data
     * @param out output writer
     * @throws GmSSLException if value is null, empty, or invalid IA5String
     */
    public static void write(byte[] value, ByteWriter out) {
        if (value == null) {
            throw new GmSSLException("Invalid IA5String value");
        }
        write(value, 0, value.length, out);
    }

    /**
     * encode bytes into DER IA5String and write it to output.
     *
     * @param value the byte array containing IA5String data
     * @param offset the start offset
     * @param length the length
     * @param out output writer
     * @throws GmSSLException if value range is invalid or not IA5String
     */
    public static void write(byte[] value, int offset, int length, ByteWriter out) {
        checkIA5String(value, offset, length);
        Asn1Der.writeTLV(ASN1_TAG_IA5String, value, offset, length, out);
    }

    /**
     * encode a string into DER IA5String and write it to output if it is present.
     *
     * @param value the IA5String value, or null if the field is absent
     * @param out output writer
     * @throws GmSSLException if value is empty or invalid IA5String
     */
    public static void writeIfPresent(String value, ByteWriter out) {
        if (value == null) {
            return;
        }
        write(value, out);
    }

    /**
     * encode bytes into DER IA5String and write it to output if it is present.
     *
     * @param value the byte array containing IA5String data, or null if the field is absent
     * @param out output writer
     * @throws GmSSLException if value is empty or invalid IA5String
     */
    public static void writeIfPresent(byte[] value, ByteWriter out) {
        if (value == null) {
            return;
        }
        write(value, out);
    }

    /**
     * read a DER IA5String from input.
     * <p></p>
     * note that this method forces the reader's internal pointer to advance
     *
     * @param in input reader
     * @return the IA5String value
     * @throws GmSSLException if the next ASN.1 value is not IA5String,
     * or the value is empty or invalid IA5String
     */
    public static String read(ByteReader in) {
        long header = Asn1Der.readHeader(in);

        if (Asn1DerHeader.tag(header) != ASN1_TAG_IA5String) {
            throw new GmSSLException("Expected IA5String");
        }

        int len = Asn1DerHeader.length(header);

        if (len <= 0) {
            throw new GmSSLException("Invalid IA5String length");
        }

        byte[] value = in.readBytes(len);
        checkIA5String(value, 0, value.length);
        return new String(value, StandardCharsets.US_ASCII);
    }

    /**
     * read a DER IA5String from input if it is present.
     *
     * @param in input reader
     * @return the IA5String value, or null if IA5String is not present
     * @throws GmSSLException if the next ASN.1 value is IA5String but invalid
     */
    public static String readIfPresent(ByteReader in) {
        if (!in.hasRemaining() || in.peekUint8() != ASN1_TAG_IA5String) {
            return null;
        }
        return read(in);
    }

    private static byte[] toIA5Bytes(String value) {
        if (!isIA5String(value)) {
            throw new GmSSLException("Invalid IA5String value");
        }

        byte[] out = new byte[value.length()];
        for (int i = 0; i < value.length(); i++) {
            out[i] = (byte) value.charAt(i);
        }
        return out;
    }

    private static void checkIA5String(byte[] value, int offset, int length) {
        if (!isIA5String(value, offset, length)) {
            throw new GmSSLException("Invalid IA5String value");
        }
    }
}
