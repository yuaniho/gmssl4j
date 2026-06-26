package org.yuaniho.asn1;

import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.GmSSLException;

import static org.yuaniho.asn1.Asn1Tag.*;

/**
 * DER BIT STRING encoder and decoder
 */
public final class Asn1BitString {
    private Asn1BitString() {}

    private static int byteLength(int nbits) {
        if (nbits < 0) {
            throw new GmSSLException("Invalid BIT STRING length");
        }
        return (int) (((long) nbits + 7) / 8);
    }

    private static void checkUnusedBitsZero(byte[] bits, int nbytes, int unusedBits) {
        if (nbytes == 0 || unusedBits == 0) {
            return;
        }

        int last = bits[nbytes - 1] & 0xff;
        int unusedMask = (1 << unusedBits) - 1;

        if ((last & unusedMask) != 0) {
            throw new GmSSLException("Non-zero unused bits in BIT STRING");
        }
    }

    /**
     * calculate the total number of bytes required
     * after encoding a bit string of length nbits into DER BIT STRING.
     *
     * @param nbits the number of valid bits
     * @return the total number of bytes
     */
    public static int encodedSize(int nbits) {
        int nbytes = byteLength(nbits);
        return Asn1Der.tlvSize(nbytes + 1);
    }

    /**
     * calculate the total number of bytes required
     * after encoding a byte array of length len into DER BIT STRING.
     *
     * @param len the number of content octets
     * @return the total number of bytes
     */
    public static int encodedSizeOfOctets(int len) {
        if (len < 0 || len > Integer.MAX_VALUE - 1) {
            throw new GmSSLException("Invalid BIT STRING length");
        }
        return Asn1Der.tlvSize(len + 1);
    }

    /**
     * calculate the total number of bytes required
     * after encoding a bit string into DER BIT STRING if it is present.
     *
     * @param bits the byte array containing the bit string data, or null if the field is absent
     * @param nbits the number of valid bits
     * @return the total number of bytes
     */
    public static int encodedSizeIfPresent(byte[] bits, int nbits) {
        int nbytes = byteLength(nbits);
        int unusedBits = nbytes * 8 - nbits;

        if (bits == null) {
            if (nbits != 0) {
                throw new GmSSLException("Null BIT STRING data");
            }
            return 0;
        }

        if (bits.length < nbytes) {
            throw new GmSSLException("Invalid BIT STRING data length");
        }

        checkUnusedBitsZero(bits, nbytes, unusedBits);
        return encodedSize(nbits);
    }

    /**
     * calculate the total number of bytes required
     * after encoding a byte array into DER BIT STRING if it is present.
     *
     * @param value the byte array containing the bit string octets, or null if the field is absent
     * @return the total number of bytes
     */
    public static int encodedSizeOfOctetsIfPresent(byte[] value) {
        if (value == null) {
            return 0;
        }
        return encodedSizeOfOctets(value.length);
    }

    /**
     * calculate the total number of bytes required
     * after encoding a byte slice into DER BIT STRING if it is present.
     *
     * @param value the byte slice containing the bit string octets, or null if the field is absent
     * @return the total number of bytes
     */
    public static int encodedSizeOfOctetsIfPresent(ByteSlice value) {
        if (value == null) {
            return 0;
        }
        return encodedSizeOfOctets(value.length());
    }

    /**
     * encode a bit string into DER BIT STRING and write it to output.
     *
     * <p>
     * the first byte of the DER BIT STRING value is the number of unused bits
     * in the last content byte.
     * </p>
     *
     * @param bits the byte array containing the bit string data
     * @param nbits the number of valid bits
     * @param out the output writer
     */
    public static void write(byte[] bits, int nbits, ByteWriter out) {
        int nbytes = byteLength(nbits);
        int unusedBits = nbytes * 8 - nbits;

        if (bits == null) {
            throw new GmSSLException("Null BIT STRING data");
        }

        if (bits.length < nbytes) {
            throw new GmSSLException("Invalid BIT STRING data length");
        }

        checkUnusedBitsZero(bits, nbytes, unusedBits);

        Asn1Der.writeHeader(ASN1_TAG_BIT_STRING, nbytes + 1, out);
        out.writeUint8(unusedBits);
        out.writeBytes(bits, 0, nbytes);
    }

    /**
     * encode a byte array into DER BIT STRING and write it to output.
     *
     * <p>
     * this method encodes a BIT STRING whose number of valid bits
     * is a multiple of 8.
     * </p>
     *
     * @param value the byte array containing the bit string octets
     * @param out the output writer
     */
    public static void writeOctets(byte[] value, ByteWriter out) {
        if (value == null) {
            throw new GmSSLException("Null BIT STRING data");
        }
        writeOctets(value, 0, value.length, out);
    }

    /**
     * encode a byte slice into DER BIT STRING and write it to output.
     *
     * <p>
     * this method encodes a BIT STRING whose number of valid bits
     * is a multiple of 8.
     * </p>
     *
     * @param value the byte slice containing the bit string octets
     * @param out the output writer
     */
    public static void writeOctets(ByteSlice value, ByteWriter out) {
        if (value == null) {
            throw new GmSSLException("Null BIT STRING data");
        }
        writeOctets(value.data(), value.offset(), value.length(), out);
    }

    /**
     * encode a byte array range into DER BIT STRING and write it to output.
     *
     * <p>
     * this method encodes a BIT STRING whose number of valid bits
     * is a multiple of 8.
     * </p>
     *
     * @param value the byte array containing the bit string octets
     * @param offset the start offset of the byte array range
     * @param length the number of bytes to be encoded
     * @param out the output writer
     */
    public static void writeOctets(byte[] value, int offset, int length, ByteWriter out) {
        if (value == null || offset < 0 || length < 0 || offset > value.length - length) {
            throw new GmSSLException("Invalid BIT STRING data range");
        }
        if (length > Integer.MAX_VALUE - 1) {
            throw new GmSSLException("Invalid BIT STRING length");
        }

        writeOctetsHeader(length, out);
        out.writeBytes(value, offset, length);
    }

    public static void writeOctetsHeader(int length, ByteWriter out) {
        if (length < 0 || length > Integer.MAX_VALUE - 1) {
            throw new GmSSLException("Invalid BIT STRING length");
        }

        Asn1Der.writeHeader(ASN1_TAG_BIT_STRING, length + 1, out);
        out.writeUint8(0);
    }

    /**
     * encode a bit string into DER BIT STRING and write it to output if it is present.
     *
     * @param bits the byte array containing the bit string data, or null if the field is absent
     * @param nbits the number of valid bits
     * @param out the output writer
     */
    public static void writeIfPresent(byte[] bits, int nbits, ByteWriter out) {
        if (bits == null) {
            if (nbits != 0) {
                throw new GmSSLException("Null BIT STRING data");
            }
            return;
        }
        write(bits, nbits, out);
    }

    /**
     * encode a byte array into DER BIT STRING and write it to output if it is present.
     *
     * @param value the byte array containing the bit string octets, or null if the field is absent
     * @param out the output writer
     */
    public static void writeOctetsIfPresent(byte[] value, ByteWriter out) {
        if (value == null) {
            return;
        }
        writeOctets(value, out);
    }

    /**
     * encode a byte slice into DER BIT STRING and write it to output if it is present.
     *
     * @param value the byte slice containing the bit string octets, or null if the field is absent
     * @param out the output writer
     */
    public static void writeOctetsIfPresent(ByteSlice value, ByteWriter out) {
        if (value == null) {
            return;
        }
        writeOctets(value, out);
    }

    /**
     * read a DER BIT STRING and return {@code BitStringValue}, a zero-copy view
     *
     * <p>
     * the returned value contains the bit string data and the number of valid bits.
     * this method does not copy the bit string data.
     * </p>
     *
     * <p>
     *     note that this method forces the reader's internal pointer to advance
     * </p>
     *
     * @param in the input reader
     * @return the DER BIT STRING value
     */
    public static Asn1BitStringValue read(ByteReader in) {
        long header = Asn1Der.readHeader(in);

        if (Asn1DerHeader.tag(header) != ASN1_TAG_BIT_STRING) {
            throw new GmSSLException("Expected BIT STRING");
        }

        int len = Asn1DerHeader.length(header);

        if (len < 1) {
            throw new GmSSLException("Invalid BIT STRING length");
        }

        int unusedBits = in.readUint8();

        if (unusedBits > 7) {
            throw new GmSSLException("Invalid unused bits");
        }

        ByteSlice data = in.readSlice(len - 1);

        if (data.isEmpty()) {
            if (unusedBits != 0) {
                throw new GmSSLException("Invalid unused bits");
            }
            return new Asn1BitStringValue(data, 0);
        }

        if (unusedBits != 0) {
            int last = data.data()[data.offset() + data.length() - 1] & 0xff;
            int unusedMask = (1 << unusedBits) - 1;

            if ((last & unusedMask) != 0) {
                throw new GmSSLException("Non-zero unused bits in BIT STRING");
            }
        }

        long bitLen = (long) data.length() * 8 - unusedBits;

        if (bitLen > Integer.MAX_VALUE) {
            throw new GmSSLException("BIT STRING too large");
        }

        return new Asn1BitStringValue(data, (int) bitLen);
    }

    /**
     * read a DER BIT STRING and return its value as a byte slice.
     *
     * <p>
     * this method only accepts a BIT STRING whose number of valid bits
     * is a multiple of 8, and does not copy the value bytes.
     * </p>
     *
     * <p>
     *     note that this method forces the reader's internal pointer to advance
     * </p>
     *
     * @param in the input reader
     * @return the byte slice of the DER BIT STRING value
     */
    public static ByteSlice readOctets(ByteReader in) {
        Asn1BitStringValue value = read(in);

        if (value.nbits() % 8 != 0) {
            throw new GmSSLException("Invalid BIT STRING octets");
        }

        return value.data();
    }

    /**
     * read a DER BIT STRING if it is present.
     *
     * @param in the input reader
     * @return the DER BIT STRING value, or null if BIT STRING is not present
     */
    public static Asn1BitStringValue readIfPresent(ByteReader in) {
        if (!in.hasRemaining() || in.peekUint8() != ASN1_TAG_BIT_STRING) {
            return null;
        }
        return read(in);
    }

    /**
     * read a DER BIT STRING as a byte slice if it is present.
     *
     * @param in the input reader
     * @return the byte slice of the DER BIT STRING value, or null if BIT STRING is not present
     */
    public static ByteSlice readOctetsIfPresent(ByteReader in) {
        if (!in.hasRemaining() || in.peekUint8() != ASN1_TAG_BIT_STRING) {
            return null;
        }
        return readOctets(in);
    }
}
