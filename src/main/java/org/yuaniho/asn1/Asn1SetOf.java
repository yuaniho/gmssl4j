package org.yuaniho.asn1;

import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.GmSSLException;

import java.util.Arrays;

import static org.yuaniho.asn1.Asn1Tag.*;

/**
 * DER SET OF encoder and decoder
 */
public final class Asn1SetOf {
    private Asn1SetOf() {}

    /**
     * calculate the total number of bytes required
     * after encoding elements into DER SET OF.
     *
     * @param elements the encoded DER elements
     * @return the total number of bytes
     * @throws GmSSLException if elements are invalid
     */
    public static int encodedSize(ByteSlice[] elements) {
        return Asn1Der.tlvSize(contentLength(elements));
    }

    /**
     * calculate the total number of bytes required
     * after encoding elements into DER SET OF if it is present.
     *
     * @param elements the encoded DER elements, or null if the field is absent
     * @return the total number of bytes
     * @throws GmSSLException if elements are invalid
     */
    public static int encodedSizeIfPresent(ByteSlice[] elements) {
        if (elements == null) {
            return 0;
        }
        return encodedSize(elements);
    }

    /**
     * encode elements into DER SET OF and write it to output.
     *
     * <p>
     * the elements are sorted by their complete DER encoding before writing.
     * </p>
     *
     * @param elements the encoded DER elements
     * @param out the output writer
     * @throws GmSSLException if elements are invalid
     */
    public static void write(ByteSlice[] elements, ByteWriter out) {
        int contentLen = contentLength(elements);
        ByteSlice[] sorted = elements.clone();

        Arrays.sort(sorted, Asn1SetOf::compare);

        Asn1Der.writeHeader(ASN1_TAG_SET, contentLen, out);
        for (ByteSlice element : sorted) {
            out.writeSlice(element);
        }
    }

    /**
     * encode elements into DER SET OF and write it to output if it is present.
     *
     * @param elements the encoded DER elements, or null if the field is absent
     * @param out the output writer
     * @throws GmSSLException if elements are invalid
     */
    public static void writeIfPresent(ByteSlice[] elements, ByteWriter out) {
        if (elements == null) {
            return;
        }
        write(elements, out);
    }

    /**
     * read a DER SET OF from input and return a reader
     * limited to the SET OF content.
     *
     * <p>
     *     note that this method forces the reader's internal pointer to advance
     * </p>
     *
     * @param in the input reader
     * @return the input reader of the SET OF content
     * @throws GmSSLException if the next ASN.1 value is not DER SET OF
     *                         or the SET OF length is invalid
     */
    public static ByteReader read(ByteReader in) {
        long header = Asn1Der.readHeader(in);

        if (Asn1DerHeader.tag(header) != ASN1_TAG_SET) {
            throw new GmSSLException("Expected SET OF");
        }

        return in.subReader(Asn1DerHeader.length(header));
    }

    /**
     * read a DER SET OF from input if it is present.
     *
     * @param in the input reader
     * @return the input reader of the SET OF content, or null if SET OF is not present
     * @throws GmSSLException if the next ASN.1 value is SET OF
     *                         or the SET OF length is invalid
     */
    public static ByteReader readIfPresent(ByteReader in) {
        if (!in.hasRemaining() || in.peekUint8() != ASN1_TAG_SET) {
            return null;
        }
        return read(in);
    }

    /**
     * check whether the SET OF content has been fully read.
     *
     * @param setOf the input reader of the SET OF content
     * @throws GmSSLException if there are unread bytes remaining
     */
    public static void requireFullyRead(ByteReader setOf) {
        setOf.requireFullyRead();
    }

    private static int contentLength(ByteSlice[] elements) {
        if (elements == null) {
            throw new GmSSLException("Invalid SET OF elements");
        }

        long len = 0;

        for (ByteSlice element : elements) {
            if (element == null || element.isEmpty()) {
                throw new GmSSLException("Invalid SET OF element");
            }
            len += element.length();
            if (len > Integer.MAX_VALUE) {
                throw new GmSSLException("SET OF too large");
            }
        }

        return (int) len;
    }

    private static int compare(ByteSlice a, ByteSlice b) {
        int len = Math.min(a.length(), b.length());

        for (int i = 0; i < len; i++) {
            int av = a.uint8At(i);
            int bv = b.uint8At(i);

            if (av != bv) {
                return av - bv;
            }
        }

        return a.length() - b.length();
    }
}
