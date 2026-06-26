package org.yuaniho.asn1;

import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.GmSSLException;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

import static org.yuaniho.asn1.Asn1Tag.*;

/**
 * DER UTF8String encoder and decoder
 */
public final class Asn1UTF8String {
    private Asn1UTF8String() {}

    /**
     * check whether the byte array is a valid UTF8String.
     *
     * @param value the byte array containing UTF-8 data
     * @return true if value is a valid non-empty UTF8String
     */
    public static boolean isUTF8String(byte[] value) {
        if (value == null) {
            return false;
        }
        return isUTF8String(value, 0, value.length);
    }

    /**
     * check whether the byte array range is a valid UTF8String.
     *
     * @param value the byte array containing UTF-8 data
     * @param offset the start offset
     * @param length the length
     * @return true if value is a valid non-empty UTF8String
     */
    public static boolean isUTF8String(byte[] value, int offset, int length) {
        if (value == null || offset < 0 || length <= 0 || offset > value.length - length) {
            return false;
        }

        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            decoder.decode(ByteBuffer.wrap(value, offset, length));
            return true;
        } catch (CharacterCodingException e) {
            return false;
        }
    }

    /**
     * calculate the total number of bytes required
     * after encoding a string into DER UTF8String.
     *
     * @param value the UTF-8 string
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is null, empty, or not encodable as UTF-8
     */
    public static int encodedSize(String value) {
        return encodedSize(toUTF8Bytes(value));
    }

    /**
     * calculate the total number of bytes required
     * after encoding UTF-8 bytes into DER UTF8String.
     *
     * @param value the byte array containing UTF-8 data
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is null, empty, or invalid UTF-8
     */
    public static int encodedSize(byte[] value) {
        if (value == null) {
            throw new GmSSLException("Invalid UTF8String value");
        }
        return encodedSize(value, 0, value.length);
    }

    /**
     * calculate the total number of bytes required
     * after encoding UTF-8 bytes into DER UTF8String.
     *
     * @param value the byte array containing UTF-8 data
     * @param offset the start offset
     * @param length the length
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value range is invalid or not UTF-8
     */
    public static int encodedSize(byte[] value, int offset, int length) {
        checkUTF8String(value, offset, length);
        return Asn1Der.tlvSize(length);
    }

    /**
     * calculate the total number of bytes required
     * after encoding a string into DER UTF8String if it is present.
     *
     * @param value the UTF-8 string, or null if the field is absent
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is empty, or not encodable as UTF-8
     */
    public static int encodedSizeIfPresent(String value) {
        if (value == null) {
            return 0;
        }
        return encodedSize(value);
    }

    /**
     * calculate the total number of bytes required
     * after encoding UTF-8 bytes into DER UTF8String if it is present.
     *
     * @param value the byte array containing UTF-8 data, or null if the field is absent
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is empty, or invalid UTF-8
     */
    public static int encodedSizeIfPresent(byte[] value) {
        if (value == null) {
            return 0;
        }
        return encodedSize(value);
    }

    /**
     * encode a string into DER UTF8String and write it to output.
     *
     * @param value the UTF-8 string
     * @param out output writer
     * @throws GmSSLException if value is null, empty, or not encodable as UTF-8
     */
    public static void write(String value, ByteWriter out) {
        write(toUTF8Bytes(value), out);
    }

    /**
     * encode UTF-8 bytes into DER UTF8String and write it to output.
     *
     * @param value the byte array containing UTF-8 data
     * @param out output writer
     * @throws GmSSLException if value is null, empty, or invalid UTF-8
     */
    public static void write(byte[] value, ByteWriter out) {
        if (value == null) {
            throw new GmSSLException("Invalid UTF8String value");
        }
        write(value, 0, value.length, out);
    }

    /**
     * encode UTF-8 bytes into DER UTF8String and write it to output.
     *
     * @param value the byte array containing UTF-8 data
     * @param offset the start offset
     * @param length the length
     * @param out output writer
     * @throws GmSSLException if value range is invalid or not UTF-8
     */
    public static void write(byte[] value, int offset, int length, ByteWriter out) {
        checkUTF8String(value, offset, length);
        Asn1Der.writeTLV(ASN1_TAG_UTF8String, value, offset, length, out);
    }

    /**
     * encode a string into DER UTF8String and write it to output if it is present.
     *
     * @param value the UTF-8 string, or null if the field is absent
     * @param out output writer
     * @throws GmSSLException if value is empty, or not encodable as UTF-8
     */
    public static void writeIfPresent(String value, ByteWriter out) {
        if (value == null) {
            return;
        }
        write(value, out);
    }

    /**
     * encode UTF-8 bytes into DER UTF8String and write it to output if it is present.
     *
     * @param value the byte array containing UTF-8 data, or null if the field is absent
     * @param out output writer
     * @throws GmSSLException if value is empty, or invalid UTF-8
     */
    public static void writeIfPresent(byte[] value, ByteWriter out) {
        if (value == null) {
            return;
        }
        write(value, out);
    }

    /**
     * read a DER UTF8String from input.
     * <p></p>
     * note that this method forces the reader's internal pointer to advance
     *
     * @param in input reader
     * @return the UTF-8 string
     * @throws GmSSLException if the next ASN.1 value is not UTF8String,
     * or the value is empty or invalid UTF-8
     */
    public static String read(ByteReader in) {
        long header = Asn1Der.readHeader(in);

        if (Asn1DerHeader.tag(header) != ASN1_TAG_UTF8String) {
            throw new GmSSLException("Expected UTF8String");
        }

        int len = Asn1DerHeader.length(header);

        if (len <= 0) {
            throw new GmSSLException("Invalid UTF8String length");
        }

        byte[] value = in.readBytes(len);
        return decodeUTF8(value, 0, value.length);
    }

    /**
     * read a DER UTF8String from input if it is present.
     *
     * @param in input reader
     * @return the UTF-8 string, or null if UTF8String is not present
     * @throws GmSSLException if the next ASN.1 value is UTF8String but invalid
     */
    public static String readIfPresent(ByteReader in) {
        if (!in.hasRemaining() || in.peekUint8() != ASN1_TAG_UTF8String) {
            return null;
        }
        return read(in);
    }

    private static byte[] toUTF8Bytes(String value) {
        if (value == null || value.isEmpty()) {
            throw new GmSSLException("Invalid UTF8String value");
        }

        CharsetEncoder encoder = StandardCharsets.UTF_8.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            ByteBuffer buffer = encoder.encode(CharBuffer.wrap(value));
            byte[] out = new byte[buffer.remaining()];
            buffer.get(out);
            return out;
        } catch (CharacterCodingException e) {
            throw new GmSSLException("Invalid UTF8String value", e);
        }
    }

    private static String decodeUTF8(byte[] value, int offset, int length) {
        checkUTF8String(value, offset, length);

        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            return decoder.decode(ByteBuffer.wrap(value, offset, length)).toString();
        } catch (CharacterCodingException e) {
            throw new GmSSLException("Invalid UTF8String value", e);
        }
    }

    private static void checkUTF8String(byte[] value, int offset, int length) {
        if (!isUTF8String(value, offset, length)) {
            throw new GmSSLException("Invalid UTF8String value");
        }
    }
}
