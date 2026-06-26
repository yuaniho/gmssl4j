package org.yuaniho.sm9.sign;

import org.yuaniho.asn1.Asn1BitString;
import org.yuaniho.asn1.Asn1Integer;
import org.yuaniho.asn1.Asn1OctetString;
import org.yuaniho.asn1.Asn1Sequence;
import org.yuaniho.asn1.Asn1Tag;
import org.yuaniho.core.Base64Util;
import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.Hex;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.sm9.base.Sm9Encoding;

public final class Sm9SignatureUtil {
    public static final int RAW_SIZE = Sm9Encoding.SCALAR_SIZE + Sm9Encoding.G1_UNCOMPRESSED_SIZE;

    private Sm9SignatureUtil() {}

    public static byte[] encodeRaw(Sm9Signature signature) {
        byte[] output = new byte[RAW_SIZE];
        encodeRaw(signature, output, 0);
        return output;
    }

    public static int encodeRaw(Sm9Signature signature, byte[] output, int offset) {
        if (signature == null) {
            throw new GmSSLException("Null SM9 signature");
        }
        Bytes.checkRange(output, offset, RAW_SIZE);

        byte[] h = Sm9Encoding.scalarToBytes(signature.hRef());
        System.arraycopy(h, 0, output, offset, h.length);
        Sm9Encoding.g1ToBytes(signature.s(), output, offset + h.length);
        return RAW_SIZE;
    }

    public static Sm9Signature decodeRaw(byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null SM9 signature encoding");
        }
        return decodeRaw(input, 0, input.length);
    }

    public static Sm9Signature decodeRaw(byte[] input, int offset, int length) {
        if (length != RAW_SIZE) {
            throw new GmSSLException("Invalid SM9 raw signature length");
        }
        Bytes.checkRange(input, offset, length);

        Uint256 h = Uint256.fromBytes(input, offset);
        return new Sm9Signature(
                h,
                Sm9Encoding.g1FromBytes(input, offset + Sm9Encoding.SCALAR_SIZE));
    }

    public static String encodeRawHex(Sm9Signature signature) {
        return Hex.encode(encodeRaw(signature));
    }

    public static Sm9Signature decodeRawHex(String hex) {
        return decodeRaw(Hex.decode(hex));
    }

    public static String encodeRawBase64(Sm9Signature signature) {
        return Base64Util.encode(encodeRaw(signature));
    }

    public static Sm9Signature decodeRawBase64(String base64) {
        return decodeRaw(Base64Util.decode(base64));
    }

    public static int encodedDerSize(Sm9Signature signature) {
        if (signature == null) {
            throw new GmSSLException("Null SM9 signature");
        }

        byte[] h = Sm9Encoding.scalarToBytes(signature.hRef());

        try {
            int contentLen = Asn1OctetString.encodedSize(h.length)
                    + Asn1BitString.encodedSizeOfOctets(Sm9Encoding.G1_UNCOMPRESSED_SIZE);
            return Asn1Sequence.encodedSize(contentLen);
        } finally {
            Bytes.clear(h);
        }
    }

    public static byte[] encodeDer(Sm9Signature signature) {
        int size = encodedDerSize(signature);
        byte[] output = new byte[size];
        encodeDer(signature, output, 0);
        return output;
    }

    public static int encodeDer(Sm9Signature signature, byte[] output, int offset) {
        if (signature == null) {
            throw new GmSSLException("Null SM9 signature");
        }

        int size = encodedDerSize(signature);
        Bytes.checkRange(output, offset, size);

        byte[] h = Sm9Encoding.scalarToBytes(signature.hRef());
        byte[] s = Sm9Encoding.g1ToBytes(signature.s());

        try {
            int contentLen = Asn1OctetString.encodedSize(h.length)
                    + Asn1BitString.encodedSizeOfOctets(s.length);

            ByteWriter out = new ByteWriter(output, offset, size);
            Asn1Sequence.writeHeader(contentLen, out);
            Asn1OctetString.write(h, out);
            Asn1BitString.writeOctets(s, out);
            out.requireFullyWritten();

            return size;
        } finally {
            Bytes.clear(h);
            Bytes.clear(s);
        }
    }

    public static Sm9Signature decodeDer(byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null SM9 signature DER encoding");
        }
        return decodeDer(input, 0, input.length);
    }

    public static Sm9Signature decodeDer(byte[] input, int offset, int length) {
        Bytes.checkRange(input, offset, length);

        ByteReader in = new ByteReader(input, offset, length);
        ByteReader seq = Asn1Sequence.read(in);

        byte[] hBytes = readHash(seq);
        ByteSlice sBytes = Asn1BitString.readOctets(seq);

        Asn1Sequence.requireFullyRead(seq);
        in.requireFullyRead();

        if (sBytes.length() != Sm9Encoding.G1_UNCOMPRESSED_SIZE) {
            throw new GmSSLException("Invalid SM9 signature point encoding");
        }

        Uint256 h = uint256FromUnsignedBytes(hBytes);
        return new Sm9Signature(h, Sm9Encoding.g1FromBytes(sBytes.data(), sBytes.offset()));
    }

    public static String encodeDerHex(Sm9Signature signature) {
        return Hex.encode(encodeDer(signature));
    }

    public static Sm9Signature decodeDerHex(String hex) {
        return decodeDer(Hex.decode(hex));
    }

    public static String encodeDerBase64(Sm9Signature signature) {
        return Base64Util.encode(encodeDer(signature));
    }

    public static Sm9Signature decodeDerBase64(String base64) {
        return decodeDer(Base64Util.decode(base64));
    }

    private static byte[] readHash(ByteReader seq) {
        if (seq.peekUint8() == Asn1Tag.ASN1_TAG_OCTET_STRING) {
            ByteSlice value = Asn1OctetString.read(seq);
            if (value.length() != Sm9Encoding.SCALAR_SIZE) {
                throw new GmSSLException("Invalid SM9 signature hash");
            }
            return value.copy();
        }
        return Asn1Integer.read(seq);
    }

    private static Uint256 uint256FromUnsignedBytes(byte[] value) {
        if (value == null || value.length == 0) {
            throw new GmSSLException("Invalid SM9 signature hash");
        }
        if (value.length > Sm9Encoding.SCALAR_SIZE) {
            throw new GmSSLException("SM9 signature hash is too large");
        }

        byte[] buf = new byte[Sm9Encoding.SCALAR_SIZE];

        try {
            System.arraycopy(value, 0, buf, Sm9Encoding.SCALAR_SIZE - value.length, value.length);
            return Uint256.fromBytes(buf);
        } finally {
            Bytes.clear(buf);
        }
    }
}
