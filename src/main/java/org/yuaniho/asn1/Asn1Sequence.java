package org.yuaniho.asn1;

import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.GmSSLException;

import static org.yuaniho.asn1.Asn1Tag.*;

/**
 * DER SEQUENCE encoder and decoder
 */
public final class Asn1Sequence {
    private Asn1Sequence() {}

    /**
     * calculate the total number of bytes required
     * after encoding content of length contentLen into DER SEQUENCE.
     *
     * @param contentLen the length of the SEQUENCE content
     * @return the total number of bytes
     * @throws GmSSLException if the content length is invalid
     */
    public static int encodedSize(int contentLen) {
        return Asn1Der.tlvSize(contentLen);
    }

    /**
     * calculate the total number of bytes required
     * after encoding content into DER SEQUENCE if it is present.
     *
     * @param contentLen the length of the SEQUENCE content, or null if the field is absent
     * @return the total number of bytes
     * @throws GmSSLException if the content length is invalid
     */
    public static int encodedSizeIfPresent(Integer contentLen) {
        if (contentLen == null) {
            return 0;
        }
        return encodedSize(contentLen);
    }

    /**
     * encode a DER SEQUENCE header and write it to output.
     *
     * <p>
     * this method only writes the tag and length fields.
     * the SEQUENCE content should be written by caller.
     * </p>
     *
     * @param contentLen the length of the SEQUENCE content
     * @param out the output writer
     * @throws GmSSLException if the content length is invalid
     */
    public static void writeHeader(int contentLen, ByteWriter out) {
        Asn1Der.writeHeader(ASN1_TAG_SEQUENCE, contentLen, out);
    }

    /**
     * encode a DER SEQUENCE header and write it to output if it is present.
     *
     * @param contentLen the length of the SEQUENCE content, or null if the field is absent
     * @param out the output writer
     * @throws GmSSLException if the content length is invalid
     */
    public static void writeHeaderIfPresent(Integer contentLen, ByteWriter out) {
        if (contentLen == null) {
            return;
        }
        writeHeader(contentLen, out);
    }

    /**
     * encode content into DER SEQUENCE and write it to output.
     *
     * @param content the SEQUENCE content
     * @param out the output writer
     * @throws GmSSLException if content is null
     */
    public static void write(byte[] content, ByteWriter out) {
        if (content == null) {
            throw new GmSSLException("Invalid SEQUENCE content");
        }
        write(content, 0, content.length, out);
    }

    /**
     * encode content into DER SEQUENCE and write it to output.
     *
     * @param content the SEQUENCE content
     * @param out the output writer
     * @throws GmSSLException if content is null
     */
    public static void write(ByteSlice content, ByteWriter out) {
        if (content == null) {
            throw new GmSSLException("Invalid SEQUENCE content");
        }
        Asn1Der.writeTLV(ASN1_TAG_SEQUENCE, content, out);
    }

    /**
     * encode content into DER SEQUENCE and write it to output.
     *
     * @param content the SEQUENCE content
     * @param offset the start offset
     * @param length the length
     * @param out the output writer
     * @throws GmSSLException if content range is invalid
     */
    public static void write(byte[] content, int offset, int length, ByteWriter out) {
        if (content == null || offset < 0 || length < 0 || offset > content.length - length) {
            throw new GmSSLException("Invalid SEQUENCE content");
        }
        Asn1Der.writeTLV(ASN1_TAG_SEQUENCE, content, offset, length, out);
    }

    /**
     * encode content into DER SEQUENCE and write it to output if it is present.
     *
     * @param content the SEQUENCE content, or null if the field is absent
     * @param out the output writer
     */
    public static void writeIfPresent(byte[] content, ByteWriter out) {
        if (content == null) {
            return;
        }
        write(content, out);
    }

    /**
     * encode content into DER SEQUENCE and write it to output if it is present.
     *
     * @param content the SEQUENCE content, or null if the field is absent
     * @param out the output writer
     */
    public static void writeIfPresent(ByteSlice content, ByteWriter out) {
        if (content == null) {
            return;
        }
        write(content, out);
    }

    /**
     * read a DER SEQUENCE from input and return a reader
     * limited to the SEQUENCE content.
     *
     * <p>
     *     note that this method forces the reader's internal pointer to advance
     * </p>
     *
     * @param in the input reader
     * @return the input reader of the SEQUENCE content
     * @throws GmSSLException if the next ASN.1 value is not DER SEQUENCE
     *                         or the SEQUENCE length is invalid
     */
    public static ByteReader read(ByteReader in) {
        long header = Asn1Der.readHeader(in);

        if (Asn1DerHeader.tag(header) != ASN1_TAG_SEQUENCE) {
            throw new GmSSLException("Expected SEQUENCE");
        }

        int len = Asn1DerHeader.length(header);
        return in.subReader(len);
    }

    /**
     * read a DER SEQUENCE from input if it is present.
     *
     * @param in the input reader
     * @return the input reader of the SEQUENCE content, or null if SEQUENCE is not present
     * @throws GmSSLException if the next ASN.1 value is SEQUENCE
     *                         or the SEQUENCE length is invalid
     */
    public static ByteReader readIfPresent(ByteReader in) {
        if (!in.hasRemaining() || in.peekUint8() != ASN1_TAG_SEQUENCE) {
            return null;
        }
        return read(in);
    }

    /**
     * check whether the SEQUENCE content has been fully read.
     *
     * @param seq the input reader of the SEQUENCE content
     * @throws GmSSLException if there are unread bytes remaining
     */
    public static void requireFullyRead(ByteReader seq) {
        seq.requireFullyRead();
    }
}
