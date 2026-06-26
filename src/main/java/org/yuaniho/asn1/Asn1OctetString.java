package org.yuaniho.asn1;

import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.ZeroCopyRange;

import static org.yuaniho.asn1.Asn1Tag.*;

/**
 * DER OCTET STRING encoder and decoder
 */
public final class Asn1OctetString {
    private Asn1OctetString() {}

    /**
     * calculate the total number of bytes required
     * after encoding a byte array of length len into DER OCTET STRING.
     *
     * @param len the DER OCTET STRING length
     * @return the total number of bytes
     */
    public static int encodedSize(int len) {
        return Asn1Der.tlvSize(len);
    }

    /**
     * calculate the total number of bytes required
     * after encoding a byte array into DER OCTET STRING if it is present.
     *
     * @param value the byte array to be encoded, or null if the field is absent
     * @return the total number of bytes
     */
    public static int encodedSizeIfPresent(byte[] value) {
        if (value == null) {
            return 0;
        }
        return encodedSize(value.length);
    }

    /**
     * calculate the total number of bytes required
     * after encoding a byte slice into DER OCTET STRING if it is present.
     *
     * @param value the byte slice to be encoded, or null if the field is absent
     * @return the total number of bytes
     */
    public static int encodedSizeIfPresent(ByteSlice value) {
        if (value == null) {
            return 0;
        }
        return encodedSize(value.length());
    }

    /**
     * encode a byte array into DER OCTET STRING and write it to output.
     *
     * @param value the byte array to be encoded
     * @param out the output writer
     */
    public static void write(byte[] value, ByteWriter out) {
        Asn1Der.writeTLV(ASN1_TAG_OCTET_STRING, value, out);
    }

    /**
     * encode a byte slice into DER OCTET STRING and write it to output.
     *
     * @param value the byte slice to be encoded
     * @param out the output writer
     */
    public static void write(ByteSlice value, ByteWriter out) {
        Asn1Der.writeTLV(ASN1_TAG_OCTET_STRING, value, out);
    }

    /**
     * encode a byte array into DER OCTET STRING and write it to output if it is present.
     *
     * @param value the byte array to be encoded, or null if the field is absent
     * @param out the output writer
     */
    public static void writeIfPresent(byte[] value, ByteWriter out) {
        if (value == null) {
            return;
        }
        write(value, out);
    }

    /**
     * encode a byte slice into DER OCTET STRING and write it to output if it is present.
     *
     * @param value the byte slice to be encoded, or null if the field is absent
     * @param out the output writer
     */
    public static void writeIfPresent(ByteSlice value, ByteWriter out) {
        if (value == null) {
            return;
        }
        write(value, out);
    }

    /**
     * encode a byte array range into DER OCTET STRING and write it to output
     *
     * @param value the byte array containing the data to be encoded
     * @param offset the start offset of the byte array range
     * @param length the number of bytes to be encoded
     * @param out the output writer
     */
    public static void write(byte[] value, int offset, int length, ByteWriter out) {
        Asn1Der.writeTLV(ASN1_TAG_OCTET_STRING, value, offset, length, out);
    }

    public static void writeHeader(int length, ByteWriter out) {
        Asn1Der.writeHeader(ASN1_TAG_OCTET_STRING, length, out);
    }

    /**
     * read a DER OCTET STRING and return its value as a byte slice
     *
     * <p>
     * this method does not copy the value bytes, the returned ByteSlice
     * references the original input buffer.
     * </p>
     *
     * <p>
     *     note that this method forces the reader's internal pointer to advance
     * </p>
     *
     * @param in the input reader
     * @return the byte slice of the DER OCTET STRING value
     */
    public static ByteSlice read(ByteReader in) {
        long range = Asn1Der.readValueRange(in, ASN1_TAG_OCTET_STRING);
        return new ByteSlice(in.array(),
                ZeroCopyRange.offset(range),
                ZeroCopyRange.length(range));
    }

    /**
     * read a DER OCTET STRING if it is present.
     *
     * @param in the input reader
     * @return the byte slice of the DER OCTET STRING value, or null if OCTET STRING is not present
     */
    public static ByteSlice readIfPresent(ByteReader in) {
        if (!in.hasRemaining() || in.peekUint8() != ASN1_TAG_OCTET_STRING) {
            return null;
        }
        return read(in);
    }

    /**
     * read a DER OCTET STRING and return the packed range value, a long value
     *
     * <p>
     * the returned range contains the offset and length of the value
     * in the original input buffer.
     * </p>
     *
     * <p>
     *     note that this method forces the reader's internal pointer to advance
     * </p>
     *
     * @param in the input reader
     * @return the range of the DER OCTET STRING value
     */
    public static long readRange(ByteReader in) {
        return Asn1Der.readValueRange(in, ASN1_TAG_OCTET_STRING);
    }

    /**
     * read a DER OCTET STRING and return the packed range value if it is present.
     *
     * @param in the input reader
     * @return the range of the DER OCTET STRING value, or -1 if OCTET STRING is not present
     */
    public static long readRangeIfPresent(ByteReader in) {
        return Asn1Der.readValueRangeIfPresent(in, ASN1_TAG_OCTET_STRING);
    }
}
