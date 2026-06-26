package org.yuaniho.asn1;

import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.GmSSLException;

import static org.yuaniho.asn1.Asn1Tag.*;

/**
 * DER SET encoder and decoder
 */
public final class Asn1Set {
    private Asn1Set() {}

    /**
     * calculate the total number of bytes required
     * after encoding content of length contentLen into DER SET.
     *
     * @param contentLen the length of the SET content
     * @return the total number of bytes
     * @throws GmSSLException if the content length is invalid
     */
    public static int encodedSize(int contentLen) {
        checkNonEmptyLength(contentLen);
        return Asn1Der.tlvSize(contentLen);
    }

    /**
     * calculate the total number of bytes required
     * after encoding content into DER SET if it is present.
     *
     * @param contentLen the length of the SET content, or null if the field is absent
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
     * encode a DER SET header and write it to output.
     *
     * <p>
     * this method only writes the tag and length fields.
     * the SET content should be written by caller.
     * </p>
     *
     * @param contentLen the length of the SET content
     * @param out the output writer
     * @throws GmSSLException if the content length is invalid
     */
    public static void writeHeader(int contentLen, ByteWriter out) {
        checkNonEmptyLength(contentLen);
        Asn1Der.writeHeader(ASN1_TAG_SET, contentLen, out);
    }

    /**
     * encode a DER SET header and write it to output if it is present.
     *
     * @param contentLen the length of the SET content, or null if the field is absent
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
     * encode content into DER SET and write it to output.
     *
     * @param content the SET content
     * @param out the output writer
     * @throws GmSSLException if content is null or empty
     */
    public static void write(byte[] content, ByteWriter out) {
        if (content == null) {
            throw new GmSSLException("Invalid SET content");
        }
        write(content, 0, content.length, out);
    }

    /**
     * encode content into DER SET and write it to output.
     *
     * @param content the SET content
     * @param out the output writer
     * @throws GmSSLException if content is null or empty
     */
    public static void write(ByteSlice content, ByteWriter out) {
        if (content == null) {
            throw new GmSSLException("Invalid SET content");
        }
        checkNonEmptyLength(content.length());
        Asn1Der.writeTLV(ASN1_TAG_SET, content, out);
    }

    /**
     * encode content into DER SET and write it to output.
     *
     * @param content the SET content
     * @param offset the start offset
     * @param length the length
     * @param out the output writer
     * @throws GmSSLException if content range is invalid or empty
     */
    public static void write(byte[] content, int offset, int length, ByteWriter out) {
        if (content == null || offset < 0 || length < 0 || offset > content.length - length) {
            throw new GmSSLException("Invalid SET content");
        }
        checkNonEmptyLength(length);
        Asn1Der.writeTLV(ASN1_TAG_SET, content, offset, length, out);
    }

    /**
     * encode content into DER SET and write it to output if it is present.
     *
     * @param content the SET content, or null if the field is absent
     * @param out the output writer
     * @throws GmSSLException if content is empty
     */
    public static void writeIfPresent(byte[] content, ByteWriter out) {
        if (content == null) {
            return;
        }
        write(content, out);
    }

    /**
     * encode content into DER SET and write it to output if it is present.
     *
     * @param content the SET content, or null if the field is absent
     * @param out the output writer
     * @throws GmSSLException if content is empty
     */
    public static void writeIfPresent(ByteSlice content, ByteWriter out) {
        if (content == null) {
            return;
        }
        write(content, out);
    }

    /**
     * read a DER SET from input and return a reader
     * limited to the SET content.
     *
     * <p>
     *     note that this method forces the reader's internal pointer to advance
     * </p>
     *
     * @param in the input reader
     * @return the input reader of the SET content
     * @throws GmSSLException if the next ASN.1 value is not DER SET
     *                         or the SET length is invalid
     */
    public static ByteReader read(ByteReader in) {
        long header = Asn1Der.readHeader(in);

        if (Asn1DerHeader.tag(header) != ASN1_TAG_SET) {
            throw new GmSSLException("Expected SET");
        }

        int len = Asn1DerHeader.length(header);
        checkNonEmptyLength(len);
        return in.subReader(len);
    }

    /**
     * read a DER SET from input if it is present.
     *
     * @param in the input reader
     * @return the input reader of the SET content, or null if SET is not present
     * @throws GmSSLException if the next ASN.1 value is SET
     *                         or the SET length is invalid
     */
    public static ByteReader readIfPresent(ByteReader in) {
        if (!in.hasRemaining() || in.peekUint8() != ASN1_TAG_SET) {
            return null;
        }
        return read(in);
    }

    /**
     * check whether the SET content has been fully read.
     *
     * @param set the input reader of the SET content
     * @throws GmSSLException if there are unread bytes remaining
     */
    public static void requireFullyRead(ByteReader set) {
        set.requireFullyRead();
    }

    private static void checkNonEmptyLength(int len) {
        if (len <= 0) {
            throw new GmSSLException("Invalid SET length");
        }
    }
}
