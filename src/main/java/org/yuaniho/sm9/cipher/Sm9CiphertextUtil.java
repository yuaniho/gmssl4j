package org.yuaniho.sm9.cipher;

import org.yuaniho.asn1.Asn1BitString;
import org.yuaniho.asn1.Asn1Integer;
import org.yuaniho.asn1.Asn1OctetString;
import org.yuaniho.asn1.Asn1Sequence;
import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.sm3.Sm3Hmac;
import org.yuaniho.sm9.math.G1Point;
import org.yuaniho.sm9.base.Sm9Encoding;

public final class Sm9CiphertextUtil {
    public static final int ENC_TYPE_XOR = 0;

    private Sm9CiphertextUtil() {}

    public static int encodedRawSize(Sm9Ciphertext ciphertext) {
        check(ciphertext);
        return Sm9Encoding.G1_UNCOMPRESSED_SIZE + Sm3Hmac.MAC_SIZE + ciphertext.c2Ref().length;
    }

    public static byte[] encodeRaw(Sm9Ciphertext ciphertext) {
        byte[] output = new byte[encodedRawSize(ciphertext)];
        encodeRaw(ciphertext, output, 0);
        return output;
    }

    public static int encodeRaw(Sm9Ciphertext ciphertext, byte[] output, int offset) {
        check(ciphertext);
        Bytes.checkRange(output, offset, encodedRawSize(ciphertext));

        int pos = offset;
        pos += Sm9Encoding.g1ToBytes(ciphertext.c1(), output, pos);
        System.arraycopy(ciphertext.c3Ref(), 0, output, pos, Sm3Hmac.MAC_SIZE);
        pos += Sm3Hmac.MAC_SIZE;
        System.arraycopy(ciphertext.c2Ref(), 0, output, pos, ciphertext.c2Ref().length);
        return pos - offset;
    }

    public static Sm9Ciphertext decodeRaw(byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null SM9 ciphertext");
        }
        return decodeRaw(input, 0, input.length);
    }

    public static Sm9Ciphertext decodeRaw(byte[] input, int offset, int length) {
        int minLength = Sm9Encoding.G1_UNCOMPRESSED_SIZE + Sm3Hmac.MAC_SIZE;
        Bytes.checkRange(input, offset, length);
        if (length < minLength) {
            throw new GmSSLException("Invalid SM9 ciphertext length");
        }

        G1Point c1 = Sm9Encoding.g1FromBytes(input, offset);
        int pos = offset + Sm9Encoding.G1_UNCOMPRESSED_SIZE;
        byte[] c3 = Bytes.copyOfRange(input, pos, Sm3Hmac.MAC_SIZE);
        pos += Sm3Hmac.MAC_SIZE;
        byte[] c2 = Bytes.copyOfRange(input, pos, length - minLength);
        return new Sm9Ciphertext(c1, c3, c2);
    }

    public static int encodedDerSize(Sm9Ciphertext ciphertext) {
        check(ciphertext);
        int contentLen = Asn1Integer.encodedSizeOfInt(ENC_TYPE_XOR)
                + Asn1BitString.encodedSizeOfOctets(Sm9Encoding.G1_UNCOMPRESSED_SIZE)
                + Asn1OctetString.encodedSize(Sm3Hmac.MAC_SIZE)
                + Asn1OctetString.encodedSize(ciphertext.c2Ref().length);
        return Asn1Sequence.encodedSize(contentLen);
    }

    public static byte[] encodeDer(Sm9Ciphertext ciphertext) {
        byte[] output = new byte[encodedDerSize(ciphertext)];
        encodeDer(ciphertext, output, 0);
        return output;
    }

    public static int encodeDer(Sm9Ciphertext ciphertext, byte[] output, int offset) {
        check(ciphertext);
        Bytes.checkRange(output, offset, encodedDerSize(ciphertext));

        ByteWriter out = new ByteWriter(output, offset, encodedDerSize(ciphertext));
        int contentLen = Asn1Integer.encodedSizeOfInt(ENC_TYPE_XOR)
                + Asn1BitString.encodedSizeOfOctets(Sm9Encoding.G1_UNCOMPRESSED_SIZE)
                + Asn1OctetString.encodedSize(Sm3Hmac.MAC_SIZE)
                + Asn1OctetString.encodedSize(ciphertext.c2Ref().length);
        Asn1Sequence.writeHeader(contentLen, out);
        Asn1Integer.writeInt(ENC_TYPE_XOR, out);
        Asn1BitString.writeOctets(Sm9Encoding.g1ToBytes(ciphertext.c1()), out);
        Asn1OctetString.write(ciphertext.c3Ref(), out);
        Asn1OctetString.write(ciphertext.c2Ref(), out);
        return out.written();
    }

    public static Sm9Ciphertext decodeDer(byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null SM9 ciphertext DER encoding");
        }
        return decodeDer(input, 0, input.length);
    }

    public static Sm9Ciphertext decodeDer(byte[] input, int offset, int length) {
        Bytes.checkRange(input, offset, length);
        ByteReader in = new ByteReader(input, offset, length);
        ByteReader seq = Asn1Sequence.read(in);
        int encType = Asn1Integer.readInt(seq);
        if (encType != ENC_TYPE_XOR) {
            throw new GmSSLException("Unsupported SM9 ciphertext encryption type");
        }

        ByteSlice c1Bytes = Asn1BitString.readOctets(seq);
        if (c1Bytes.length() != Sm9Encoding.G1_UNCOMPRESSED_SIZE) {
            throw new GmSSLException("Invalid SM9 ciphertext C1 encoding");
        }
        ByteSlice c3 = Asn1OctetString.read(seq);
        if (c3.length() != Sm3Hmac.MAC_SIZE) {
            throw new GmSSLException("Invalid SM9 ciphertext C3 encoding");
        }
        ByteSlice c2 = Asn1OctetString.read(seq);
        seq.requireFullyRead();
        in.requireFullyRead();

        G1Point c1 = Sm9Encoding.g1FromBytes(c1Bytes.data(), c1Bytes.offset());
        return new Sm9Ciphertext(c1, c3.copy(), c2.copy());
    }

    private static void check(Sm9Ciphertext ciphertext) {
        if (ciphertext == null) {
            throw new GmSSLException("Null SM9 ciphertext");
        }
    }
}
