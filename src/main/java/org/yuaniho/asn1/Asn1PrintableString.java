package org.yuaniho.asn1;

import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.GmSSLException;

import java.nio.charset.StandardCharsets;

import static org.yuaniho.asn1.Asn1Tag.*;

/**
 * DER PrintableString encoder and decoder
 */
public final class Asn1PrintableString {
    private Asn1PrintableString() {}

    /**
     * check whether the string is a valid PrintableString.
     *
     * @param value the string
     * @return true if value is a valid non-empty PrintableString
     */
    public static boolean isPrintableString(String value) {
        if (value == null || value.isEmpty()) {
            return false;
        }

        for (int i = 0; i < value.length(); i++) {
            if (!isPrintableChar(value.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    /**
     * check whether the byte array is a valid PrintableString.
     *
     * @param value the byte array
     * @return true if value is a valid non-empty PrintableString
     */
    public static boolean isPrintableString(byte[] value) {
        if (value == null) {
            return false;
        }
        return isPrintableString(value, 0, value.length);
    }

    /**
     * check whether the byte array range is a valid PrintableString.
     *
     * @param value the byte array
     * @param offset the start offset
     * @param length the length
     * @return true if value is a valid non-empty PrintableString
     */
    public static boolean isPrintableString(byte[] value, int offset, int length) {
        if (value == null || offset < 0 || length <= 0 || offset > value.length - length) {
            return false;
        }

        for (int i = 0; i < length; i++) {
            if (!isPrintableChar(value[offset + i] & 0xff)) {
                return false;
            }
        }
        return true;
    }

    /**
     * compare two PrintableString values after trimming surrounding spaces
     * and ignoring ASCII letter case.
     *
     * @param a the first string
     * @param b the second string
     * @return true if the strings match
     */
    public static boolean caseIgnoreMatch(String a, String b) {
        if (a == null || b == null) {
            return false;
        }

        a = trimSpaces(a);
        b = trimSpaces(b);

        if (a.length() != b.length()) {
            return false;
        }

        for (int i = 0; i < a.length(); i++) {
            if (toUpperAscii(a.charAt(i)) != toUpperAscii(b.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    /**
     * calculate the total number of bytes required
     * after encoding a string into DER PrintableString.
     *
     * @param value the PrintableString value
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is null, empty, or invalid PrintableString
     */
    public static int encodedSize(String value) {
        return Asn1Der.tlvSize(toPrintableBytes(value).length);
    }

    /**
     * calculate the total number of bytes required
     * after encoding bytes into DER PrintableString.
     *
     * @param value the byte array containing PrintableString data
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is null, empty, or invalid PrintableString
     */
    public static int encodedSize(byte[] value) {
        if (value == null) {
            throw new GmSSLException("Invalid PrintableString value");
        }
        return encodedSize(value, 0, value.length);
    }

    /**
     * calculate the total number of bytes required
     * after encoding bytes into DER PrintableString.
     *
     * @param value the byte array containing PrintableString data
     * @param offset the start offset
     * @param length the length
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value range is invalid or not PrintableString
     */
    public static int encodedSize(byte[] value, int offset, int length) {
        checkPrintableString(value, offset, length);
        return Asn1Der.tlvSize(length);
    }

    /**
     * calculate the total number of bytes required
     * after encoding a string into DER PrintableString if it is present.
     *
     * @param value the PrintableString value, or null if the field is absent
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is empty or invalid PrintableString
     */
    public static int encodedSizeIfPresent(String value) {
        if (value == null) {
            return 0;
        }
        return encodedSize(value);
    }

    /**
     * calculate the total number of bytes required
     * after encoding bytes into DER PrintableString if it is present.
     *
     * @param value the byte array containing PrintableString data, or null if the field is absent
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is empty or invalid PrintableString
     */
    public static int encodedSizeIfPresent(byte[] value) {
        if (value == null) {
            return 0;
        }
        return encodedSize(value);
    }

    /**
     * encode a string into DER PrintableString and write it to output.
     *
     * @param value the PrintableString value
     * @param out output writer
     * @throws GmSSLException if value is null, empty, or invalid PrintableString
     */
    public static void write(String value, ByteWriter out) {
        write(toPrintableBytes(value), out);
    }

    /**
     * encode bytes into DER PrintableString and write it to output.
     *
     * @param value the byte array containing PrintableString data
     * @param out output writer
     * @throws GmSSLException if value is null, empty, or invalid PrintableString
     */
    public static void write(byte[] value, ByteWriter out) {
        if (value == null) {
            throw new GmSSLException("Invalid PrintableString value");
        }
        write(value, 0, value.length, out);
    }

    /**
     * encode bytes into DER PrintableString and write it to output.
     *
     * @param value the byte array containing PrintableString data
     * @param offset the start offset
     * @param length the length
     * @param out output writer
     * @throws GmSSLException if value range is invalid or not PrintableString
     */
    public static void write(byte[] value, int offset, int length, ByteWriter out) {
        checkPrintableString(value, offset, length);
        Asn1Der.writeTLV(ASN1_TAG_PrintableString, value, offset, length, out);
    }

    /**
     * encode a string into DER PrintableString and write it to output if it is present.
     *
     * @param value the PrintableString value, or null if the field is absent
     * @param out output writer
     * @throws GmSSLException if value is empty or invalid PrintableString
     */
    public static void writeIfPresent(String value, ByteWriter out) {
        if (value == null) {
            return;
        }
        write(value, out);
    }

    /**
     * encode bytes into DER PrintableString and write it to output if it is present.
     *
     * @param value the byte array containing PrintableString data, or null if the field is absent
     * @param out output writer
     * @throws GmSSLException if value is empty or invalid PrintableString
     */
    public static void writeIfPresent(byte[] value, ByteWriter out) {
        if (value == null) {
            return;
        }
        write(value, out);
    }

    /**
     * read a DER PrintableString from input.
     * <p></p>
     * note that this method forces the reader's internal pointer to advance
     *
     * @param in input reader
     * @return the PrintableString value
     * @throws GmSSLException if the next ASN.1 value is not PrintableString,
     * or the value is empty or invalid PrintableString
     */
    public static String read(ByteReader in) {
        long header = Asn1Der.readHeader(in);

        if (Asn1DerHeader.tag(header) != ASN1_TAG_PrintableString) {
            throw new GmSSLException("Expected PrintableString");
        }

        int len = Asn1DerHeader.length(header);

        if (len <= 0) {
            throw new GmSSLException("Invalid PrintableString length");
        }

        byte[] value = in.readBytes(len);
        checkPrintableString(value, 0, value.length);
        return new String(value, StandardCharsets.US_ASCII);
    }

    /**
     * read a DER PrintableString from input if it is present.
     *
     * @param in input reader
     * @return the PrintableString value, or null if PrintableString is not present
     * @throws GmSSLException if the next ASN.1 value is PrintableString but invalid
     */
    public static String readIfPresent(ByteReader in) {
        if (!in.hasRemaining() || in.peekUint8() != ASN1_TAG_PrintableString) {
            return null;
        }
        return read(in);
    }

    private static byte[] toPrintableBytes(String value) {
        if (!isPrintableString(value)) {
            throw new GmSSLException("Invalid PrintableString value");
        }

        byte[] out = new byte[value.length()];
        for (int i = 0; i < value.length(); i++) {
            out[i] = (byte) value.charAt(i);
        }
        return out;
    }

    private static void checkPrintableString(byte[] value, int offset, int length) {
        if (!isPrintableString(value, offset, length)) {
            throw new GmSSLException("Invalid PrintableString value");
        }
    }

    private static boolean isPrintableChar(int ch) {
        if (('0' <= ch && ch <= '9')
                || ('a' <= ch && ch <= 'z')
                || ('A' <= ch && ch <= 'Z')) {
            return true;
        }

        return switch (ch) {
            case ' ', '\'', '(', ')', '+', ',', '-', '.', '/', ':', '=', '?' -> true;
            default -> false;
        };
    }

    private static String trimSpaces(String value) {
        int start = 0;
        int end = value.length();

        while (start < end && value.charAt(start) == ' ') {
            start++;
        }
        while (start < end && value.charAt(end - 1) == ' ') {
            end--;
        }
        return value.substring(start, end);
    }

    private static char toUpperAscii(char ch) {
        if ('a' <= ch && ch <= 'z') {
            return (char) (ch - ('a' - 'A'));
        }
        return ch;
    }
}
