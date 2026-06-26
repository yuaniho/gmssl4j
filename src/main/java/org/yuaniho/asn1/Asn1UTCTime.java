package org.yuaniho.asn1;

import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.GmSSLException;

import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;

import static org.yuaniho.asn1.Asn1Tag.*;

/**
 * DER UTCTime encoder and decoder
 */
public final class Asn1UTCTime {
    private static final int UTC_TIME_STRLEN = 13;

    private Asn1UTCTime() {}

    /**
     * get DER encoded size of UTCTime value.
     *
     * @return encoded size including tag, length and value fields
     */
    public static int encodedSize() {
        return Asn1Der.tlvSize(UTC_TIME_STRLEN);
    }

    /**
     * get DER encoded size of UTCTime value if it is present.
     *
     * @param value the UTCTime value, or null if the field is absent
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is outside the supported UTCTime range
     */
    public static int encodedSizeIfPresent(Instant value) {
        if (value == null) {
            return 0;
        }
        format(value);
        return encodedSize();
    }

    /**
     * get DER encoded size of UTCTime epoch seconds if it is present.
     *
     * @param epochSecond the UTCTime value, or null if the field is absent
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if epochSecond is outside the supported UTCTime range
     */
    public static int encodedSizeOfEpochSecondIfPresent(Long epochSecond) {
        if (epochSecond == null) {
            return 0;
        }
        return encodedSizeIfPresent(Instant.ofEpochSecond(epochSecond));
    }

    /**
     * format an instant as UTCTime string.
     *
     * @param value the instant
     * @return UTCTime string in YYMMDDHHMMSSZ form
     * @throws GmSSLException if value is outside the supported UTCTime range
     */
    public static String format(Instant value) {
        if (value == null) {
            throw new GmSSLException("Invalid UTCTime value");
        }

        LocalDateTime time = LocalDateTime.ofInstant(value, ZoneOffset.UTC);
        int year = time.getYear();

        if (year < 1950 || year > 2049) {
            throw new GmSSLException("Invalid UTCTime value");
        }

        char[] out = new char[UTC_TIME_STRLEN];
        put2(out, 0, year % 100);
        put2(out, 2, time.getMonthValue());
        put2(out, 4, time.getDayOfMonth());
        put2(out, 6, time.getHour());
        put2(out, 8, time.getMinute());
        put2(out, 10, time.getSecond());
        out[12] = 'Z';
        return new String(out);
    }

    /**
     * parse UTCTime string.
     *
     * @param value UTCTime string in YYMMDDHHMMSSZ form
     * @return the instant
     * @throws GmSSLException if value is not a valid UTCTime string
     */
    public static Instant parse(String value) {
        if (value == null || value.length() != UTC_TIME_STRLEN) {
            throw new GmSSLException("Invalid UTCTime value");
        }

        for (int i = 0; i < UTC_TIME_STRLEN - 1; i++) {
            if (!isDigit(value.charAt(i))) {
                throw new GmSSLException("Invalid UTCTime value");
            }
        }
        if (value.charAt(UTC_TIME_STRLEN - 1) != 'Z') {
            throw new GmSSLException("Invalid UTCTime value");
        }

        int year = val(value.charAt(0)) * 10 + val(value.charAt(1));
        year += year < 50 ? 2000 : 1900;

        int month = val(value.charAt(2)) * 10 + val(value.charAt(3));
        int day = val(value.charAt(4)) * 10 + val(value.charAt(5));
        int hour = val(value.charAt(6)) * 10 + val(value.charAt(7));
        int minute = val(value.charAt(8)) * 10 + val(value.charAt(9));
        int second = val(value.charAt(10)) * 10 + val(value.charAt(11));

        if (year < 1950 || year > 2049) {
            throw new GmSSLException("Invalid UTCTime value");
        }

        try {
            return LocalDateTime.of(year, month, day, hour, minute, second).toInstant(ZoneOffset.UTC);
        } catch (DateTimeException e) {
            throw new GmSSLException("Invalid UTCTime value", e);
        }
    }

    /**
     * encode an instant into DER UTCTime and write it to output.
     *
     * @param value the UTCTime value
     * @param out output writer
     * @throws GmSSLException if value is null or outside the supported UTCTime range
     */
    public static void write(Instant value, ByteWriter out) {
        byte[] data = format(value).getBytes(StandardCharsets.US_ASCII);
        Asn1Der.writeTLV(ASN1_TAG_UTCTime, data, out);
    }

    /**
     * encode epoch seconds into DER UTCTime and write it to output.
     *
     * @param epochSecond the UTCTime value
     * @param out output writer
     * @throws GmSSLException if epochSecond is outside the supported UTCTime range
     */
    public static void writeEpochSecond(long epochSecond, ByteWriter out) {
        write(Instant.ofEpochSecond(epochSecond), out);
    }

    /**
     * encode an instant into DER UTCTime and write it to output if it is present.
     *
     * @param value the UTCTime value, or null if the field is absent
     * @param out output writer
     * @throws GmSSLException if value is outside the supported UTCTime range
     */
    public static void writeIfPresent(Instant value, ByteWriter out) {
        if (value == null) {
            return;
        }
        write(value, out);
    }

    /**
     * encode epoch seconds into DER UTCTime and write it to output if it is present.
     *
     * @param epochSecond the UTCTime value, or null if the field is absent
     * @param out output writer
     * @throws GmSSLException if epochSecond is outside the supported UTCTime range
     */
    public static void writeEpochSecondIfPresent(Long epochSecond, ByteWriter out) {
        if (epochSecond == null) {
            return;
        }
        writeEpochSecond(epochSecond, out);
    }

    /**
     * read a DER UTCTime from input.
     * <p></p>
     * note that this method forces the reader's internal pointer to advance
     *
     * @param in input reader
     * @return the UTCTime value
     * @throws GmSSLException if the next ASN.1 value is not UTCTime,
     * or the value is not supported
     */
    public static Instant read(ByteReader in) {
        long header = Asn1Der.readHeader(in);

        if (Asn1DerHeader.tag(header) != ASN1_TAG_UTCTime) {
            throw new GmSSLException("Expected UTCTime");
        }

        int len = Asn1DerHeader.length(header);

        if (len != UTC_TIME_STRLEN) {
            throw new GmSSLException("Invalid UTCTime length");
        }

        return parse(new String(in.readBytes(len), StandardCharsets.US_ASCII));
    }

    /**
     * read a DER UTCTime from input as epoch seconds.
     *
     * @param in input reader
     * @return the UTCTime value
     * @throws GmSSLException if the next ASN.1 value is not UTCTime,
     * or the value is not supported
     */
    public static long readEpochSecond(ByteReader in) {
        return read(in).getEpochSecond();
    }

    /**
     * read a DER UTCTime from input if it is present.
     *
     * @param in input reader
     * @return the UTCTime value, or null if UTCTime is not present
     * @throws GmSSLException if the next ASN.1 value is UTCTime but invalid
     */
    public static Instant readIfPresent(ByteReader in) {
        if (!in.hasRemaining() || in.peekUint8() != ASN1_TAG_UTCTime) {
            return null;
        }
        return read(in);
    }

    /**
     * read a DER UTCTime from input as epoch seconds if it is present.
     *
     * @param in input reader
     * @return the UTCTime value, or null if UTCTime is not present
     * @throws GmSSLException if the next ASN.1 value is UTCTime but invalid
     */
    public static Long readEpochSecondIfPresent(ByteReader in) {
        Instant value = readIfPresent(in);

        if (value == null) {
            return null;
        }
        return value.getEpochSecond();
    }

    private static boolean isDigit(char ch) {
        return '0' <= ch && ch <= '9';
    }

    private static int val(char ch) {
        return ch - '0';
    }

    private static void put2(char[] out, int offset, int value) {
        out[offset] = (char) ('0' + value / 10);
        out[offset + 1] = (char) ('0' + value % 10);
    }
}
