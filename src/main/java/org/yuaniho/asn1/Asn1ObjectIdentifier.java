package org.yuaniho.asn1;

import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.ObjectIdentifier;

import java.util.Arrays;

import static org.yuaniho.asn1.Asn1Tag.*;

/**
 * DER OBJECT IDENTIFIER encoder and decoder
 */
public final class Asn1ObjectIdentifier {
    private static final int MAX_NODES = 32;

    private Asn1ObjectIdentifier() {}

    /**
     * calculate the total number of bytes required
     * after encoding an object identifier into DER OBJECT IDENTIFIER.
     *
     * @param value the object identifier
     * @return the total number of bytes
     * @throws GmSSLException if any OID node is invalid
     */
    public static int encodedSize(ObjectIdentifier value) {
        int valueLen = valueSize(value);
        return Asn1Der.tlvSize(valueLen);
    }

    /**
     * calculate the total number of bytes required
     * after encoding an object identifier into DER OBJECT IDENTIFIER if it is present.
     *
     * @param value the object identifier, or null if the field is absent
     * @return the total number of bytes
     * @throws GmSSLException if any OID node is invalid
     */
    public static int encodedSizeIfPresent(ObjectIdentifier value) {
        if (value == null) {
            return 0;
        }
        return encodedSize(value);
    }

    /**
     * encode an object identifier into DER OBJECT IDENTIFIER
     * and write it to output.
     *
     * @param value the object identifier
     * @param out the output writer
     * @throws GmSSLException if any OID node is invalid
     */
    public static void write(ObjectIdentifier value, ByteWriter out) {
        int valueLen = valueSize(value);
        Asn1Der.writeHeader(ASN1_TAG_OBJECT_IDENTIFIER, valueLen, out);

        writeBase128(firstSubIdentifier(value), out);

        for (int i = 2; i < value.nodeCount(); i++) {
            writeBase128(value.nodeAt(i), out);
        }
    }

    /**
     * encode an object identifier into DER OBJECT IDENTIFIER
     * and write it to output if it is present.
     *
     * @param value the object identifier, or null if the field is absent
     * @param out the output writer
     * @throws GmSSLException if any OID node is invalid
     */
    public static void writeIfPresent(ObjectIdentifier value, ByteWriter out) {
        if (value == null) {
            return;
        }
        write(value, out);
    }

    /**
     * read a DER OBJECT IDENTIFIER from input.
     *
     * <p>
     *     note that this method forces the reader's internal pointer to advance
     * </p>
     *
     * @param in the input reader
     * @return the object identifier
     * @throws GmSSLException if the next ASN.1 value is not OBJECT IDENTIFIER
     * or the OID encoding is invalid
     */
    public static ObjectIdentifier read(ByteReader in) {
        long header = Asn1Der.readHeader(in);

        if (Asn1DerHeader.tag(header) != ASN1_TAG_OBJECT_IDENTIFIER) {
            throw new GmSSLException("Expected OBJECT IDENTIFIER");
        }

        int len = Asn1DerHeader.length(header);
        ByteReader value = in.subReader(len);

        if (!value.hasRemaining()) {
            throw new GmSSLException("Invalid OID length");
        }

        int[] tmp = new int[MAX_NODES];
        int count = 0;

        long first = readBase128(value);

        if (first < 40) {
            tmp[count++] = 0;
            tmp[count++] = (int) first;
        } else if (first < 80) {
            tmp[count++] = 1;
            tmp[count++] = (int) (first - 40);
        } else {
            long second = first - 80;
            if (second > Integer.MAX_VALUE) {
                throw new GmSSLException("OID node too large");
            }
            tmp[count++] = 2;
            tmp[count++] = (int) second;
        }

        while (value.hasRemaining()) {
            if (count >= MAX_NODES) {
                throw new GmSSLException("Too many OID nodes");
            }
            tmp[count++] = toOidNode(readBase128(value));
        }

        return ObjectIdentifier.of(Arrays.copyOf(tmp, count));
    }

    /**
     * read a DER OBJECT IDENTIFIER from input if it is present.
     *
     * @param in the input reader
     * @return the object identifier, or null if OBJECT IDENTIFIER is not present
     * @throws GmSSLException if the next ASN.1 value is OBJECT IDENTIFIER
     * or the OID encoding is invalid
     */
    public static ObjectIdentifier readIfPresent(ByteReader in) {
        if (!in.hasRemaining() || in.peekUint8() != ASN1_TAG_OBJECT_IDENTIFIER) {
            return null;
        }
        return read(in);
    }

    /**
     * calculate the value length of this DER OBJECT IDENTIFIER.
     *
     * @param value the object identifier
     * @return the value length
     * @throws GmSSLException if any OID node is invalid
     */
    private static int valueSize(ObjectIdentifier value) {
        if (value == null) {
            throw new GmSSLException("Invalid OBJECT IDENTIFIER");
        }

        int len = base128Size(firstSubIdentifier(value));
        for (int i = 2; i < value.nodeCount(); i++) {
            len += base128Size(value.nodeAt(i));
        }
        return len;
    }

    /**
     * calculate the number of bytes required
     * after encoding an OID node into base-128 form.
     *
     * @param value the OID node value
     * @return the number of bytes
     * @throws GmSSLException if the OID node value is negative
     */
    private static int base128Size(long value) {
        if (value < 0 || value > 0xffffffffL) {
            throw new GmSSLException("Invalid OID node");
        }

        int size = 1;
        while ((value >>>= 7) != 0) {
            size++;
        }
        return size;
    }

    /**
     * encode an OID node into base-128 form and write it to output.
     *
     * @param value the OID node value
     * @param out the output writer
     * @throws GmSSLException if the value less then 0
     */
    private static void writeBase128(long value, ByteWriter out) {
        if (value < 0 || value > 0xffffffffL) {
            throw new GmSSLException("Invalid OID node");
        }

        int size = base128Size(value);

        for (int i = size - 1; i >= 0; i--) {
            int b = (int) ((value >>> (i * 7)) & 0x7f);
            if (i != 0) {
                b |= 0x80;
            }
            out.writeUint8(b);
        }
    }

    /**
     * read an OID node encoded in base-128 form from input.
     *
     * <p>
     *     note that this method forces the reader's internal pointer to advance
     * </p>
     *
     * @param in the input reader
     * @return the OID node value
     * @throws GmSSLException if the OID node is too large
     */
    private static long readBase128(ByteReader in) {
        long value = 0;
        int count = 0;

        while (true) {
            int b = in.readUint8();

            if (count >= 5) {
                throw new GmSSLException("OID node too large");
            }
            if (count == 0 && b == 0x80) {
                throw new GmSSLException("Non-minimal OID node");
            }

            value = (value << 7) | (b & 0x7f);
            count++;

            if (value > 0xffffffffL) {
                throw new GmSSLException("OID node too large");
            }
            if ((b & 0x80) == 0) {
                return value;
            }
        }
    }

    /**
     * get the first subidentifier value.
     *
     * @param value the object identifier
     * @return the first subidentifier value
     */
    private static long firstSubIdentifier(ObjectIdentifier value) {
        return (long) value.nodeAt(0) * 40 + value.nodeAt(1);
    }

    /**
     * convert an OID node value to int.
     *
     * @param value the OID node value
     * @return the OID node value as int
     * @throws GmSSLException if the OID node is too large
     */
    private static int toOidNode(long value) {
        if (value > Integer.MAX_VALUE) {
            throw new GmSSLException("OID node too large");
        }
        return (int) value;
    }
}
