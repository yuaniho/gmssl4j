package org.yuaniho.asn1;

import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.GmSSLException;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;

import static org.yuaniho.asn1.Asn1Tag.*;

/**
 * ASN.1 Time encoder and decoder
 */
public final class Asn1Time {
    private Asn1Time() {}

    /**
     * get DER encoded size of ASN.1 Time value.
     *
     * @param value the ASN.1 Time value
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is null or outside the supported time range
     */
    public static int encodedSize(Instant value) {
        if (useUTCTime(value)) {
            return Asn1UTCTime.encodedSizeIfPresent(value);
        }
        return Asn1GeneralizedTime.encodedSizeIfPresent(value);
    }

    /**
     * get DER encoded size of ASN.1 Time value if it is present.
     *
     * @param value the ASN.1 Time value, or null if the field is absent
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if value is outside the supported time range
     */
    public static int encodedSizeIfPresent(Instant value) {
        if (value == null) {
            return 0;
        }
        return encodedSize(value);
    }

    /**
     * get DER encoded size of ASN.1 Time epoch seconds if it is present.
     *
     * @param epochSecond the ASN.1 Time value, or null if the field is absent
     * @return encoded size including tag, length and value fields
     * @throws GmSSLException if epochSecond is outside the supported time range
     */
    public static int encodedSizeOfEpochSecondIfPresent(Long epochSecond) {
        if (epochSecond == null) {
            return 0;
        }
        return encodedSize(Instant.ofEpochSecond(epochSecond));
    }

    /**
     * encode an instant into DER ASN.1 Time and write it to output.
     *
     * @param value the ASN.1 Time value
     * @param out output writer
     * @throws GmSSLException if value is null or outside the supported time range
     */
    public static void write(Instant value, ByteWriter out) {
        if (useUTCTime(value)) {
            Asn1UTCTime.write(value, out);
        } else {
            Asn1GeneralizedTime.write(value, out);
        }
    }

    /**
     * encode epoch seconds into DER ASN.1 Time and write it to output.
     *
     * @param epochSecond the ASN.1 Time value
     * @param out output writer
     * @throws GmSSLException if epochSecond is outside the supported time range
     */
    public static void writeEpochSecond(long epochSecond, ByteWriter out) {
        write(Instant.ofEpochSecond(epochSecond), out);
    }

    /**
     * encode an instant into DER ASN.1 Time and write it to output if it is present.
     *
     * @param value the ASN.1 Time value, or null if the field is absent
     * @param out output writer
     * @throws GmSSLException if value is outside the supported time range
     */
    public static void writeIfPresent(Instant value, ByteWriter out) {
        if (value == null) {
            return;
        }
        write(value, out);
    }

    /**
     * encode epoch seconds into DER ASN.1 Time and write it to output if it is present.
     *
     * @param epochSecond the ASN.1 Time value, or null if the field is absent
     * @param out output writer
     * @throws GmSSLException if epochSecond is outside the supported time range
     */
    public static void writeEpochSecondIfPresent(Long epochSecond, ByteWriter out) {
        if (epochSecond == null) {
            return;
        }
        writeEpochSecond(epochSecond, out);
    }

    /**
     * read a DER ASN.1 Time from input.
     * <p></p>
     * note that this method forces the reader's internal pointer to advance
     *
     * @param in input reader
     * @return the ASN.1 Time value
     * @throws GmSSLException if the next ASN.1 value is not Time,
     * or the value is not supported
     */
    public static Instant read(ByteReader in) {
        if (!in.hasRemaining()) {
            throw new GmSSLException("Expected Time");
        }

        int tag = in.peekUint8();

        if (tag == ASN1_TAG_UTCTime) {
            return Asn1UTCTime.read(in);
        }
        if (tag == ASN1_TAG_GeneralizedTime) {
            return Asn1GeneralizedTime.read(in);
        }
        throw new GmSSLException("Expected Time");
    }

    /**
     * read a DER ASN.1 Time from input as epoch seconds.
     *
     * @param in input reader
     * @return the ASN.1 Time value
     * @throws GmSSLException if the next ASN.1 value is not Time,
     * or the value is not supported
     */
    public static long readEpochSecond(ByteReader in) {
        return read(in).getEpochSecond();
    }

    /**
     * read a DER ASN.1 Time from input if it is present.
     *
     * @param in input reader
     * @return the ASN.1 Time value, or null if Time is not present
     * @throws GmSSLException if the next ASN.1 value is Time but invalid
     */
    public static Instant readIfPresent(ByteReader in) {
        if (!in.hasRemaining()) {
            return null;
        }

        int tag = in.peekUint8();

        if (tag != ASN1_TAG_UTCTime && tag != ASN1_TAG_GeneralizedTime) {
            return null;
        }
        return read(in);
    }

    /**
     * read a DER ASN.1 Time from input as epoch seconds if it is present.
     *
     * @param in input reader
     * @return the ASN.1 Time value, or null if Time is not present
     * @throws GmSSLException if the next ASN.1 value is Time but invalid
     */
    public static Long readEpochSecondIfPresent(ByteReader in) {
        Instant value = readIfPresent(in);

        if (value == null) {
            return null;
        }
        return value.getEpochSecond();
    }

    private static boolean useUTCTime(Instant value) {
        if (value == null) {
            throw new GmSSLException("Invalid Time value");
        }

        int year = LocalDateTime.ofInstant(value, ZoneOffset.UTC).getYear();
        return 1950 <= year && year <= 2049;
    }
}
