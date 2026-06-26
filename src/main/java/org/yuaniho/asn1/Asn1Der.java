package org.yuaniho.asn1;

import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.GmSSLException;

import static org.yuaniho.asn1.Asn1Tag.*;

/**
 * DER util
 */
public final class Asn1Der {
    private Asn1Der() {}

    /**
     * calculate the DER header size
     *
     * @param valueLen the length of DER value field
     * @return the header size
     */
    public static int headerSize(int valueLen) {
        return 1 + Asn1DerLength.sizeOf(valueLen);
    }

    /**
     * calculate the DER tlv size
     *
     * @param valueLen the length of DER value field
     * @return the tlv size
     */
    public static int tlvSize(int valueLen) {
        return headerSize(valueLen) + valueLen;
    }

    /**
     * get the DER tag of an implicit context-specific field
     *
     * @param index the context-specific tag index
     * @return the DER tag
     * @throws GmSSLException if the index is invalid
     */
    public static int implicitTag(int index) {
        checkContextSpecificIndex(index);
        return ASN1_TAG_CONTENT_SPECIFIC | index;
    }

    /**
     * get the DER tag of an explicit context-specific field
     *
     * @param index the context-specific tag index
     * @return the DER tag
     * @throws GmSSLException if the index is invalid
     */
    public static int explicitTag(int index) {
        checkContextSpecificIndex(index);
        return ASN1_TAG_CONTENT_SPECIFIC | ASN1_TAG_CONSTRUCTED | index;
    }

    /**
     * calculate the total number of bytes required
     * after encoding content of length contentLen into explicit context-specific field.
     *
     * @param index the context-specific tag index
     * @param contentLen the length of the explicit content
     * @return the total number of bytes
     * @throws GmSSLException if the index or content length is invalid
     */
    public static int encodedSizeOfExplicit(int index, int contentLen) {
        explicitTag(index);
        return tlvSize(contentLen);
    }

    /**
     * calculate the total number of bytes required
     * after encoding content into explicit context-specific field if it is present.
     *
     * @param index the context-specific tag index
     * @param contentLen the length of the explicit content, or null if the field is absent
     * @return the total number of bytes
     * @throws GmSSLException if the index or content length is invalid
     */
    public static int encodedSizeOfExplicitIfPresent(int index, Integer contentLen) {
        if (contentLen == null) {
            return 0;
        }
        return encodedSizeOfExplicit(index, contentLen);
    }

    /**
     * write DER tag field and length field into a byte array
     *
     * @param tag the DER tag
     * @param valueLen the length of the DER value field
     * @param out output writer
     * @throws GmSSLException if the tag is outside the tag range
     */
    public static void writeHeader(int tag, int valueLen, ByteWriter out) {
        if (tag < 0 || tag > 0xff) {
            throw new GmSSLException("Invalid ASN.1 tag");
        }
        out.writeUint8(tag);
        Asn1DerLength.write(valueLen, out);
    }

    /**
     * write DER TLV object into a byte array
     *
     * @param tag the DER tag
     * @param value the DER value field
     * @param out output writer
     * @throws GmSSLException if the value is null, or the tag is outside the tag range
     */
    public static void writeTLV(int tag, byte[] value, ByteWriter out) {
        if (value == null) {
            throw new GmSSLException("DER value must not be null");
        }

        writeHeader(tag, value.length, out);
        out.writeBytes(value);
    }

    /**
     * write DER TLV object into a byte array
     *
     * @param tag the DER tag
     * @param value the DER value field
     * @param out output writer
     * @throws GmSSLException if the value is null, or the tag is outside the tag range
     */
    public static void writeTLV(int tag, ByteSlice value, ByteWriter out) {
        if (value == null) {
            throw new GmSSLException("DER value must not be null");
        }

        writeHeader(tag, value.length(), out);
        out.writeSlice(value);
    }

    /**
     * write DER TLV object into a byte array if it is present
     *
     * @param tag the DER tag
     * @param value the DER value field, or null if the field is absent
     * @param out output writer
     * @throws GmSSLException if the tag is outside the tag range
     */
    public static void writeTLVIfPresent(int tag, byte[] value, ByteWriter out) {
        if (value == null) {
            return;
        }

        writeTLV(tag, value, out);
    }

    /**
     * write DER TLV object into a byte array if it is present
     *
     * @param tag the DER tag
     * @param value the DER value field, or null if the field is absent
     * @param out output writer
     * @throws GmSSLException if the tag is outside the tag range
     */
    public static void writeTLVIfPresent(int tag, ByteSlice value, ByteWriter out) {
        if (value == null) {
            return;
        }

        writeTLV(tag, value, out);
    }


    /**
     * write DER TLV object from a byte array range into a byte array
     *
     * @param tag the DER tag
     * @param value the source DER value field
     * @param offset the start offset of the value field
     * @param length the length of the value field
     * @param out output writer
     * @throws GmSSLException if the tag is outside the tag range
     */
    public static void writeTLV(int tag, byte[] value, int offset, int length, ByteWriter out) {
        if (value == null || offset < 0 || length < 0 || offset > value.length - length) {
            throw new GmSSLException("Invalid DER value range");
        }

        writeHeader(tag, length, out);
        out.writeBytes(value, offset, length);
    }

    /**
     * write an already encoded DER TLV object into a byte array
     *
     * @param encoded the encoded DER TLV object
     * @param out output writer
     * @throws GmSSLException if encoded is null
     */
    public static void writeEncoded(ByteSlice encoded, ByteWriter out) {
        if (encoded == null) {
            throw new GmSSLException("Encoded DER value must not be null");
        }

        out.writeSlice(encoded);
    }

    /**
     * write an already encoded DER TLV object into a byte array if it is present
     *
     * @param encoded the encoded DER TLV object, or null if the field is absent
     * @param out output writer
     */
    public static void writeEncodedIfPresent(ByteSlice encoded, ByteWriter out) {
        if (encoded == null) {
            return;
        }

        writeEncoded(encoded, out);
    }

    /**
     * read DER tag field and length field from a byte reader
     *<p></p>
     * note that this method forces the reader's internal pointer to advance
     *
     * @param in input reader
     * @return packed DER header containing tag and value length
     */
    public static long readHeader(ByteReader in) {
        int tag = in.readUint8();
        int len = Asn1DerLength.read(in);
        return Asn1DerHeader.headerPack(tag, len);
    }

    /**
     * read DER tag field and length field if the expected tag is present
     *
     * @param in input reader
     * @param expectedTag the expected DER tag
     * @return packed DER header containing tag and value length, or -1 if the expected tag is not present
     */
    public static long readHeaderIfPresent(ByteReader in, int expectedTag) {
        if (!in.hasRemaining() || in.peekUint8() != expectedTag) {
            return -1L;
        }
        return readHeader(in);
    }

    /**
     * read DER TLV object from a byte reader
     *<p></p>
     * note that this method forces the reader's internal pointer to advance
     *
     * @param in input reader
     * @return zero-copy view of DER tag, value and encoded TLV
     */
    public static Asn1DerTlv readTLV(ByteReader in) {
        int start = in.position();
        long header = readHeader(in);
        int tag = Asn1DerHeader.tag(header);
        int len = Asn1DerHeader.length(header);

        ByteSlice value = in.readSlice(len);
        ByteSlice encoded = new ByteSlice(in.array(), start, in.position() - start);
        return new Asn1DerTlv(tag, value, encoded);
    }

    /**
     * read DER TLV object with the expected tag from a byte reader
     *<p></p>
     * note that this method forces the reader's internal pointer to advance
     *
     * @param in input reader
     * @param expectedTag the expected DER tag
     * @return zero-copy view of DER tag, value and encoded TLV
     * @throws GmSSLException if the DER tag is not the expected tag
     */
    public static Asn1DerTlv readTLV(ByteReader in, int expectedTag) {
        if (!in.hasRemaining() || in.peekUint8() != expectedTag) {
            throw new GmSSLException("Unexpected ASN.1 tag");
        }
        return readTLV(in);
    }

    /**
     * read DER TLV object if it is present
     *
     * @param in input reader
     * @return zero-copy view of DER tag, value and encoded TLV, or null if no data remains
     */
    public static Asn1DerTlv readTLVIfPresent(ByteReader in) {
        if (!in.hasRemaining()) {
            return null;
        }
        return readTLV(in);
    }

    /**
     * read DER TLV object with the expected tag if it is present
     *
     * @param in input reader
     * @param expectedTag the expected DER tag
     * @return zero-copy view of DER tag, value and encoded TLV,
     * or null if the expected tag is not present
     */
    public static Asn1DerTlv readTLVIfPresent(ByteReader in, int expectedTag) {
        if (!in.hasRemaining() || in.peekUint8() != expectedTag) {
            return null;
        }
        return readTLV(in);
    }

    /**
     * read DER value field range with the expected tag
     * <p></p>
     * note that this method forces the reader's internal pointer to advance
     *
     * @param in input reader
     * @param expectedTag the expected DER tag
     * @return the range of the DER value field
     * @throws GmSSLException if the DER tag is not the expected tag
     */
    public static long readValueRange(ByteReader in, int expectedTag) {
        long header = readHeader(in);

        int tag = Asn1DerHeader.tag(header);
        int len = Asn1DerHeader.length(header);

        if (tag != expectedTag) {
            throw new GmSSLException("Unexpected ASN.1 tag");
        }

        return in.readRange(len);
    }

    /**
     * read DER value field with the expected tag
     * <p></p>
     * note that this method forces the reader's internal pointer to advance
     *
     * @param in input reader
     * @param expectedTag the expected DER tag
     * @return zero-copy view of DER value field
     * @throws GmSSLException if the DER tag is not the expected tag
     */
    public static ByteSlice readValue(ByteReader in, int expectedTag) {
        long header = readHeader(in);

        int tag = Asn1DerHeader.tag(header);
        int len = Asn1DerHeader.length(header);

        if (tag != expectedTag) {
            throw new GmSSLException("Unexpected ASN.1 tag");
        }

        return in.readSlice(len);
    }

    /**
     * read DER value object from a byte reader
     *
     * @param in input reader
     * @return zero-copy view of DER tag and value
     */
    public static Asn1DerValue readValue(ByteReader in) {
        long header = Asn1Der.readHeader(in);
        int tag = Asn1DerHeader.tag(header);
        int len = Asn1DerHeader.length(header);
        return new Asn1DerValue(tag, in.readSlice(len));
    }

    /**
     * read DER value field with the expected tag if it is present
     *
     * @param in input reader
     * @param expectedTag the expected DER tag
     * @return zero-copy view of DER value field, or null if the expected tag is not present
     */
    public static ByteSlice readValueIfPresent(ByteReader in, int expectedTag) {
        if (!in.hasRemaining() || in.peekUint8() != expectedTag) {
            return null;
        }
        return readValue(in, expectedTag);
    }

    /**
     * read DER value field range if the expected tag is present
     *
     * @param in input reader
     * @param expectedTag the expected DER tag
     * @return the range of the DER value field, or -1 if the expected tag is not present
     */
    public static long readValueRangeIfPresent(ByteReader in, int expectedTag) {
        if (!in.hasRemaining() || in.peekUint8() != expectedTag) {
            return -1L;
        }
        return readValueRange(in, expectedTag);
    }

    /**
     * write an implicit context-specific DER header into a byte array
     *
     * @param index the context-specific tag index
     * @param valueLen the length of the DER value field
     * @param out output writer
     * @throws GmSSLException if the index or length is invalid
     */
    public static void writeImplicitHeader(int index, int valueLen, ByteWriter out) {
        writeHeader(implicitTag(index), valueLen, out);
    }

    /**
     * write an implicit context-specific DER value into a byte array
     *
     * @param index the context-specific tag index
     * @param value the DER value field
     * @param out output writer
     * @throws GmSSLException if the value is null, or the index is invalid
     */
    public static void writeImplicit(int index, byte[] value, ByteWriter out) {
        writeTLV(implicitTag(index), value, out);
    }

    /**
     * write an implicit context-specific DER value into a byte array
     *
     * @param index the context-specific tag index
     * @param value the DER value field
     * @param out output writer
     * @throws GmSSLException if the value is null, or the index is invalid
     */
    public static void writeImplicit(int index, ByteSlice value, ByteWriter out) {
        writeTLV(implicitTag(index), value, out);
    }

    /**
     * write an implicit context-specific DER value into a byte array if it is present
     *
     * @param index the context-specific tag index
     * @param value the DER value field, or null if the field is absent
     * @param out output writer
     * @throws GmSSLException if the index is invalid
     */
    public static void writeImplicitIfPresent(int index, byte[] value, ByteWriter out) {
        writeTLVIfPresent(implicitTag(index), value, out);
    }

    /**
     * write an implicit context-specific DER value into a byte array if it is present
     *
     * @param index the context-specific tag index
     * @param value the DER value field, or null if the field is absent
     * @param out output writer
     * @throws GmSSLException if the index is invalid
     */
    public static void writeImplicitIfPresent(int index, ByteSlice value, ByteWriter out) {
        writeTLVIfPresent(implicitTag(index), value, out);
    }

    /**
     * read an implicit context-specific DER value field
     * <p></p>
     * note that this method forces the reader's internal pointer to advance
     *
     * @param in input reader
     * @param index the context-specific tag index
     * @return zero-copy view of DER value field
     * @throws GmSSLException if the DER tag is not the expected implicit tag
     */
    public static ByteSlice readImplicit(ByteReader in, int index) {
        return readValue(in, implicitTag(index));
    }

    /**
     * read an implicit context-specific DER value field if it is present
     *
     * @param in input reader
     * @param index the context-specific tag index
     * @return zero-copy view of DER value field, or null if the implicit tag is not present
     */
    public static ByteSlice readImplicitIfPresent(ByteReader in, int index) {
        return readValueIfPresent(in, implicitTag(index));
    }

    /**
     * read an implicit context-specific DER value field range
     * <p></p>
     * note that this method forces the reader's internal pointer to advance
     *
     * @param in input reader
     * @param index the context-specific tag index
     * @return the range of the DER value field
     * @throws GmSSLException if the DER tag is not the expected implicit tag
     */
    public static long readImplicitRange(ByteReader in, int index) {
        return readValueRange(in, implicitTag(index));
    }

    /**
     * read an implicit context-specific DER value field range if it is present
     *
     * @param in input reader
     * @param index the context-specific tag index
     * @return the range of the DER value field, or -1 if the implicit tag is not present
     */
    public static long readImplicitRangeIfPresent(ByteReader in, int index) {
        return readValueRangeIfPresent(in, implicitTag(index));
    }

    /**
     * write an explicit context-specific DER header into a byte array
     *
     * @param index the context-specific tag index
     * @param valueLen the length of the DER value field
     * @param out output writer
     * @throws GmSSLException if the index or length is invalid
     */
    public static void writeExplicitHeader(int index, int valueLen, ByteWriter out) {
        writeHeader(explicitTag(index), valueLen, out);
    }

    /**
     * write an explicit context-specific DER value into a byte array
     *
     * @param index the context-specific tag index
     * @param value the DER value field
     * @param out output writer
     * @throws GmSSLException if the value is null, or the index is invalid
     */
    public static void writeExplicit(int index, byte[] value, ByteWriter out) {
        writeTLV(explicitTag(index), value, out);
    }

    /**
     * write an explicit context-specific DER value into a byte array
     *
     * @param index the context-specific tag index
     * @param value the DER value field
     * @param out output writer
     * @throws GmSSLException if the value is null, or the index is invalid
     */
    public static void writeExplicit(int index, ByteSlice value, ByteWriter out) {
        writeTLV(explicitTag(index), value, out);
    }

    /**
     * write an explicit context-specific DER value into a byte array if it is present
     *
     * @param index the context-specific tag index
     * @param value the DER value field, or null if the field is absent
     * @param out output writer
     * @throws GmSSLException if the index is invalid
     */
    public static void writeExplicitIfPresent(int index, byte[] value, ByteWriter out) {
        writeTLVIfPresent(explicitTag(index), value, out);
    }

    /**
     * write an explicit context-specific DER value into a byte array if it is present
     *
     * @param index the context-specific tag index
     * @param value the DER value field, or null if the field is absent
     * @param out output writer
     * @throws GmSSLException if the index is invalid
     */
    public static void writeExplicitIfPresent(int index, ByteSlice value, ByteWriter out) {
        writeTLVIfPresent(explicitTag(index), value, out);
    }

    /**
     * read an explicit context-specific DER value field as a byte reader
     * <p></p>
     * note that this method forces the reader's internal pointer to advance
     *
     * @param in input reader
     * @param index the context-specific tag index
     * @return input reader of the explicit value field
     * @throws GmSSLException if the DER tag is not the expected explicit tag
     */
    public static ByteReader readExplicit(ByteReader in, int index) {
        int expectedTag = explicitTag(index);
        long header = readHeader(in);

        if (Asn1DerHeader.tag(header) != expectedTag) {
            throw new GmSSLException("Unexpected ASN.1 tag");
        }

        return in.subReader(Asn1DerHeader.length(header));
    }

    /**
     * read an explicit context-specific DER value field as a byte reader if it is present
     *
     * @param in input reader
     * @param index the context-specific tag index
     * @return input reader of the explicit value field, or null if the explicit tag is not present
     */
    public static ByteReader readExplicitIfPresent(ByteReader in, int index) {
        int expectedTag = explicitTag(index);

        if (!in.hasRemaining() || in.peekUint8() != expectedTag) {
            return null;
        }
        return readExplicit(in, index);
    }

    /**
     * skip any DER TLV object from a byte reader
     *
     * @param in input reader
     */
    public static void skipAny(ByteReader in) {
        long header = readHeader(in);
        in.skip(Asn1DerHeader.length(header));
    }

    /**
     * peek DER tag from a byte reader
     *
     * @param in input reader
     * @return the DER tag
     */
    public static int peekTag(ByteReader in) {
        return in.peekUint8();
    }

    /**
     * check whether the next DER tag is the expected tag.
     *
     * <p>
     * this method does not advance the reader's internal pointer.
     * </p>
     *
     * @param in input reader
     * @param tag the expected DER tag
     * @return true if the expected tag is present
     * @throws GmSSLException if the tag is outside the tag range
     */
    public static boolean isTag(ByteReader in, int tag) {
        if (tag < 0 || tag > 0xff) {
            throw new GmSSLException("Invalid ASN.1 tag");
        }
        return in.hasRemaining() && in.peekUint8() == tag;
    }

    private static void checkContextSpecificIndex(int index) {
        if (index < 0 || index >= 31) {
            throw new GmSSLException("Invalid ASN.1 tag index");
        }
    }
}
