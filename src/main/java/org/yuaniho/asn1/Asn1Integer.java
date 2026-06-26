package org.yuaniho.asn1;

import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.GmSSLException;

import java.math.BigInteger;
import java.util.Arrays;

import static org.yuaniho.asn1.Asn1Tag.*;
import static org.yuaniho.core.Unsigned.*;

/**
 * DER INTEGER encoder and decoder, this util only accepts nonnegative integer
 */
public final class Asn1Integer {
    private Asn1Integer() {}

    /**
     * calculate size of DER INTEGER from an unsigned big-endian integer bytes
     *
     * @param value the unsigned big-endian integer bytes
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is null or empty
     */
    public static int encodedSize(byte[] value) {
        if (value == null) {
            throw new GmSSLException("Invalid INTEGER value");
        }
        return encodedSize(value, 0, value.length);
    }

    /**
     * calculate size of DER INTEGER from an unsigned big-endian integer bytes
     * if it is present
     *
     * @param value the unsigned big-endian integer bytes, or null if the field is absent
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is empty
     */
    public static int encodedSizeIfPresent(byte[] value) {
        if (value == null) {
            return 0;
        }
        return encodedSize(value);
    }

    /**
     * calculate size of DER INTEGER from an unsigned big-endian integer byte slice
     *
     * @param value the unsigned big-endian integer byte slice
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is null or empty
     */
    public static int encodedSize(ByteSlice value) {
        if (value == null) {
            throw new GmSSLException("Invalid INTEGER value");
        }
        return encodedSize(value.data(), value.offset(), value.length());
    }

    /**
     * calculate size of DER INTEGER from an unsigned big-endian integer byte slice
     * if it is present
     *
     * @param value the unsigned big-endian integer byte slice, or null if the field is absent
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is empty
     */
    public static int encodedSizeIfPresent(ByteSlice value) {
        if (value == null) {
            return 0;
        }
        return encodedSize(value);
    }

    /**
     * calculate size of DER INTEGER from an unsigned big-endian integer bytes range
     *
     * @param value the unsigned big-endian integer bytes
     * @param offset the start offset
     * @param length the length
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value range is invalid
     */
    public static int encodedSize(byte[] value, int offset, int length) {
        checkUnsignedIntegerValue(value, offset, length);

        int normalizedOffset = normalizedOffset(value, offset, length);
        int normalizedLength = normalizedLength(offset, length, normalizedOffset);
        boolean needLeadingZero = needLeadingZero(value, normalizedOffset);

        return Asn1Der.tlvSize(normalizedLength + (needLeadingZero ? 1 : 0));
    }

    /**
     * write unsigned big-endian integer bytes into DER INTEGER
     *
     * @param value the unsigned big-endian integer bytes
     * @param out the output writer
     * @throws GmSSLException if value is null or empty
     */
    public static void write(byte[] value, ByteWriter out) {
        if (value == null) {
            throw new GmSSLException("Invalid INTEGER value");
        }
        write(value, 0, value.length, out);
    }

    /**
     * write unsigned big-endian integer bytes into DER INTEGER if it is present
     *
     * @param value the unsigned big-endian integer bytes, or null if the field is absent
     * @param out the output writer
     * @throws GmSSLException if value is empty
     */
    public static void writeIfPresent(byte[] value, ByteWriter out) {
        if (value == null) {
            return;
        }
        write(value, out);
    }

    /**
     * write unsigned big-endian integer byte slice into DER INTEGER
     *
     * @param value the unsigned big-endian integer byte slice
     * @param out the output writer
     * @throws GmSSLException if value is null or empty
     */
    public static void write(ByteSlice value, ByteWriter out) {
        if (value == null) {
            throw new GmSSLException("Invalid INTEGER value");
        }
        write(value.data(), value.offset(), value.length(), out);
    }

    /**
     * write unsigned big-endian integer byte slice into DER INTEGER if it is present
     *
     * @param value the unsigned big-endian integer byte slice, or null if the field is absent
     * @param out the output writer
     * @throws GmSSLException if value is empty
     */
    public static void writeIfPresent(ByteSlice value, ByteWriter out) {
        if (value == null) {
            return;
        }
        write(value, out);
    }

    /**
     * write unsigned big-endian integer bytes range into DER INTEGER
     *
     * @param value the unsigned big-endian integer bytes
     * @param offset the start offset
     * @param length the length
     * @param out the output writer
     * @throws GmSSLException if value range is invalid
     */
    public static void write(byte[] value, int offset, int length, ByteWriter out) {
        checkUnsignedIntegerValue(value, offset, length);

        int normalizedOffset = normalizedOffset(value, offset, length);
        int normalizedLength = normalizedLength(offset, length, normalizedOffset);
        boolean needLeadingZero = needLeadingZero(value, normalizedOffset);
        int derLen = normalizedLength + (needLeadingZero ? 1 : 0);

        Asn1Der.writeHeader(ASN1_TAG_INTEGER, derLen, out);

        if (needLeadingZero) {
            out.writeUint8(0x00);
        }

        out.writeBytes(value, normalizedOffset, normalizedLength);
    }

    /**
     * read DER INTEGER as unsigned big-endian integer bytes
     * <p></p>
     * notes that, this method forces the reader's internal pointer to advance
     *
     * @param in input reader
     * @return the unsigned big-endian integer bytes
     */
    public static byte[] read(ByteReader in) {
        long header = Asn1Der.readHeader(in);

        if (Asn1DerHeader.tag(header) != ASN1_TAG_INTEGER) {
            throw new GmSSLException("Expected INTEGER");
        }

        int len = Asn1DerHeader.length(header);

        if (len <= 0) {
            throw new GmSSLException("Invalid INTEGER length");
        }

        int first = in.peekUint8();

        if ((first & 0x80) != 0) {
            throw new GmSSLException("Negative INTEGER not supported");
        }

        byte[] value = in.readBytes(len);

        if (value.length > 1 && value[0] == 0x00) {
            if ((value[1] & 0x80) == 0) {
                throw new GmSSLException("Non-minimal INTEGER encoding");
            }
            return Arrays.copyOfRange(value, 1, value.length);
        }

        return value;
    }

    /**
     * read DER INTEGER as unsigned big-endian integer bytes if it is present
     *
     * @param in input reader
     * @return the unsigned big-endian integer bytes, or null if INTEGER is not present
     */
    public static byte[] readIfPresent(ByteReader in) {
        if (!in.hasRemaining() || in.peekUint8() != ASN1_TAG_INTEGER) {
            return null;
        }
        return read(in);
    }

    /**
     * calculate size of DER INTEGER from a big integer value
     *
     * @param value the big integer value
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is null or negative
     */
    public static int encodedSize(BigInteger value) {
        if (value == null) {
            throw new GmSSLException("value is null");
        }
        if (value.signum() < 0) {
            throw new GmSSLException("Negative INTEGER not supported");
        }

        return encodedSize(value.toByteArray());
    }

    /**
     * calculate size of DER INTEGER from a big integer value if it is present
     *
     * @param value the big integer value, or null if the field is absent
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is negative
     */
    public static int encodedSizeOfBigIntegerIfPresent(BigInteger value) {
        if (value == null) {
            return 0;
        }
        return encodedSize(value);
    }

    /**
     * write big integer value into DER INTEGER
     *
     * @param value the big integer value
     * @param out output writer
     * @throws GmSSLException if value is null or negative
     */
    public static void write(BigInteger value, ByteWriter out) {
        if (value == null) {
            throw new GmSSLException("value is null");
        }
        if (value.signum() < 0) {
            throw new GmSSLException("Negative INTEGER not supported");
        }

        write(value.toByteArray(), out);
    }

    /**
     * write big integer value into DER INTEGER if it is present
     *
     * @param value the big integer value, or null if the field is absent
     * @param out output writer
     * @throws GmSSLException if value is negative
     */
    public static void writeBigIntegerIfPresent(BigInteger value, ByteWriter out) {
        if (value == null) {
            return;
        }
        write(value, out);
    }

    /**
     * read DER INTEGER as a big integer value
     * <p></p>
     * notes that, this method forces the reader's internal pointer to advance
     *
     * @param in input reader
     * @return the big integer value
     */
    public static BigInteger readBigInteger(ByteReader in) {
        return new BigInteger(1, read(in));
    }

    /**
     * read DER INTEGER as a big integer value if it is present
     *
     * @param in input reader
     * @return the big integer value, or null if INTEGER is not present
     */
    public static BigInteger readBigIntegerIfPresent(ByteReader in) {
        byte[] value = readIfPresent(in);

        if (value == null) {
            return null;
        }
        return new BigInteger(1, value);
    }

    /**
     * calculate size of DER INTEGER from a uint32 value
     *
     * @param value the uint32 value
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is outside the uint32 range
     */
    public static int encodedSizeOfUint32(long value) {
        checkUint32(value);

        int valueLen = uint32ValueLength(value);
        boolean needLeadingZero = ((value >>> ((valueLen - 1) * 8)) & 0x80L) != 0;

        return Asn1Der.tlvSize(valueLen + (needLeadingZero ? 1 : 0));
    }

    /**
     * calculate size of DER INTEGER from a uint32 value if it is present
     *
     * @param value the uint32 value, or null if the field is absent
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is outside the uint32 range
     */
    public static int encodedSizeOfUint32IfPresent(Long value) {
        if (value == null) {
            return 0;
        }
        return encodedSizeOfUint32(value);
    }

    /**
     * write uint32 value into DER INTEGER
     *
     * @param value the uint32 value
     * @param out output writer
     * @throws GmSSLException if value is outside the uint32 range
     */
    public static void writeUint32(long value, ByteWriter out) {
        checkUint32(value);

        byte[] buf = new byte[4];
        buf[0] = (byte) (value >>> 24);
        buf[1] = (byte) (value >>> 16);
        buf[2] = (byte) (value >>> 8);
        buf[3] = (byte) value;

        int off = 0;
        while (off < 3 && buf[off] == 0) {
            off++;
        }

        write(buf, off, 4 - off, out);
    }

    /**
     * write uint32 value into DER INTEGER if it is present
     *
     * @param value the uint32 value, or null if the field is absent
     * @param out output writer
     * @throws GmSSLException if value is outside the uint32 range
     */
    public static void writeUint32IfPresent(Long value, ByteWriter out) {
        if (value == null) {
            return;
        }
        writeUint32(value, out);
    }

    /**
     * read DER INTEGER as a uint32 value
     * <p></p>
     * notes that, this method forces the reader's internal pointer to advance
     *
     * @param in input reader
     * @return the uint32 value, a long value
     */
    public static long readUint32(ByteReader in) {
        byte[] bytes = read(in);

        if (bytes.length > 4) {
            throw new GmSSLException("INTEGER too large for uint32");
        }

        long value = 0;
        for (byte b : bytes) {
            value = (value << 8) | (b & 0xffL);
        }

        return value;
    }

    /**
     * read DER INTEGER as a uint32 value if it is present
     *
     * @param in input reader
     * @return the uint32 value, or null if INTEGER is not present
     */
    public static Long readUint32IfPresent(ByteReader in) {
        if (!in.hasRemaining() || in.peekUint8() != ASN1_TAG_INTEGER) {
            return null;
        }
        return readUint32(in);
    }

    /**
     * calculate size of a byte array that int value converted
     *
     * @param value the value
     * @return the size
     * @throws GmSSLException if value less then 0
     */
    public static int encodedSizeOfInt(int value) {
        if (value < 0) {
            throw new GmSSLException("Negative INTEGER not supported");
        }

        return encodedSizeOfUint32(value);
    }

    /**
     * calculate size of a byte array that int value converted if it is present
     *
     * @param value the value, or null if the field is absent
     * @return the size
     * @throws GmSSLException if value less then 0
     */
    public static int encodedSizeOfIntIfPresent(Integer value) {
        if (value == null) {
            return 0;
        }
        return encodedSizeOfInt(value);
    }

    /**
     * write DER INTEGER value into a byte array
     *
     * @param value the DER INTEGER value
     * @param out the output writer
     * @throws GmSSLException if the value less then 0
     */
    public static void writeInt(int value, ByteWriter out) {
        if (value < 0) {
            throw new GmSSLException("Negative INTEGER not supported");
        }

        writeUint32(value, out);
    }

    /**
     * write DER INTEGER value into a byte array if it is present
     *
     * @param value the DER INTEGER value, or null if the field is absent
     * @param out the output writer
     * @throws GmSSLException if the value less then 0
     */
    public static void writeIntIfPresent(Integer value, ByteWriter out) {
        if (value == null) {
            return;
        }
        writeInt(value, out);
    }

    /**
     * read DER INTEGER from a byte array
     * <p></p>
     * notes that, this method forces the reader's internal pointer to advance
     *
     * @param in input reader
     * @return the DER INTEGER, a int value
     */
    public static int readInt(ByteReader in) {
        long value = readUint32(in);

        if (value > Integer.MAX_VALUE) {
            throw new GmSSLException("INTEGER overflow");
        }

        return (int) value;
    }

    /**
     * read DER INTEGER from a byte array if it is present
     *
     * @param in input reader
     * @return the DER INTEGER, or null if INTEGER is not present
     */
    public static Integer readIntIfPresent(ByteReader in) {
        if (!in.hasRemaining() || in.peekUint8() != ASN1_TAG_INTEGER) {
            return null;
        }
        return readInt(in);
    }

    private static void checkUnsignedIntegerValue(byte[] value, int offset, int length) {
        if (value == null || offset < 0 || length <= 0 || offset > value.length - length) {
            throw new GmSSLException("Invalid INTEGER value");
        }
    }

    private static int normalizedOffset(byte[] value, int offset, int length) {
        int end = offset + length;

        while (offset < end - 1 && value[offset] == 0) {
            offset++;
        }

        return offset;
    }

    private static int normalizedLength(int offset, int length, int normalizedOffset) {
        return length - (normalizedOffset - offset);
    }

    private static boolean needLeadingZero(byte[] value, int offset) {
        return (value[offset] & 0x80) != 0;
    }

    private static int uint32ValueLength(long value) {
        if (value <= 0xffL) return 1;
        if (value <= 0xffffL) return 2;
        if (value <= 0xffffffL) return 3;
        return 4;
    }
}
