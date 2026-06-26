package org.yuaniho.sm2.sign;

import org.yuaniho.sm2.curve.Sm2Curve;
import org.yuaniho.asn1.Asn1Integer;
import org.yuaniho.asn1.Asn1Sequence;
import org.yuaniho.core.Base64Util;
import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.Hex;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.math.Uint256;

public final class Sm2SignatureUtil {
    public static final int RAW_SIZE = Uint256.BYTE_SIZE * 2;

    public static final int DER_MAX_SIZE = 72;

    private Sm2SignatureUtil() {}

    public static byte[] encodeRaw(Sm2Signature signature) {
        byte[] output = new byte[RAW_SIZE];
        encodeRaw(signature, output, 0);
        return output;
    }

    public static int encodeRaw(Sm2Signature signature, byte[] output, int offset) {
        if (signature == null) {
            throw new GmSSLException("Null SM2 signature");
        }
        Bytes.checkRange(output, offset, RAW_SIZE);
        signature.r().toBytes(output, offset);
        signature.s().toBytes(output, offset + Uint256.BYTE_SIZE);
        return RAW_SIZE;
    }

    public static Sm2Signature decodeRaw(byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null SM2 signature encoding");
        }
        return decodeRaw(Sm2Curve.curve(), input, 0, input.length);
    }

    public static Sm2Signature decodeRaw(EcCurve curve, byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null SM2 signature encoding");
        }
        return decodeRaw(curve, input, 0, input.length);
    }

    public static Sm2Signature decodeRaw(EcCurve curve, byte[] input, int offset, int length) {
        if (curve == null) {
            throw new GmSSLException("Null EC curve");
        }
        if (length != RAW_SIZE) {
            throw new GmSSLException("Invalid SM2 raw signature length");
        }
        Bytes.checkRange(input, offset, length);

        Uint256 r = Uint256.fromBytes(input, offset);
        Uint256 s = Uint256.fromBytes(input, offset + Uint256.BYTE_SIZE);
        return new Sm2Signature(curve, r, s);
    }

    public static String encodeRawHex(Sm2Signature signature) {
        return Hex.encode(encodeRaw(signature));
    }

    public static Sm2Signature decodeRawHex(String hex) {
        return decodeRaw(Hex.decode(hex));
    }

    public static Sm2Signature decodeRawHex(EcCurve curve, String hex) {
        return decodeRaw(curve, Hex.decode(hex));
    }

    public static String encodeRawBase64(Sm2Signature signature) {
        return Base64Util.encode(encodeRaw(signature));
    }

    public static Sm2Signature decodeRawBase64(String base64) {
        return decodeRaw(Base64Util.decode(base64));
    }

    public static Sm2Signature decodeRawBase64(EcCurve curve, String base64) {
        return decodeRaw(curve, Base64Util.decode(base64));
    }

    public static int encodedDerSize(Sm2Signature signature) {
        if (signature == null) {
            throw new GmSSLException("Null SM2 signature");
        }

        byte[] r = signature.r().toBytes();
        byte[] s = signature.s().toBytes();

        try {
            int contentLen = Asn1Integer.encodedSize(r) + Asn1Integer.encodedSize(s);
            return Asn1Sequence.encodedSize(contentLen);
        } finally {
            Bytes.clear(r);
            Bytes.clear(s);
        }
    }

    public static byte[] encodeDer(Sm2Signature signature) {
        int size = encodedDerSize(signature);
        byte[] output = new byte[size];
        encodeDer(signature, output, 0);
        return output;
    }

    public static int encodeDer(Sm2Signature signature, byte[] output, int offset) {
        if (signature == null) {
            throw new GmSSLException("Null SM2 signature");
        }

        int size = encodedDerSize(signature);
        Bytes.checkRange(output, offset, size);

        byte[] r = signature.r().toBytes();
        byte[] s = signature.s().toBytes();

        try {
            int contentLen = Asn1Integer.encodedSize(r) + Asn1Integer.encodedSize(s);

            ByteWriter out = new ByteWriter(output, offset, size);
            Asn1Sequence.writeHeader(contentLen, out);
            Asn1Integer.write(r, out);
            Asn1Integer.write(s, out);
            out.requireFullyWritten();

            return size;
        } finally {
            Bytes.clear(r);
            Bytes.clear(s);
        }
    }

    public static Sm2Signature decodeDer(byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null SM2 signature encoding");
        }
        return decodeDer(Sm2Curve.curve(), input, 0, input.length);
    }

    public static Sm2Signature decodeDer(EcCurve curve, byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null SM2 signature encoding");
        }
        return decodeDer(curve, input, 0, input.length);
    }

    public static Sm2Signature decodeDer(EcCurve curve, byte[] input, int offset, int length) {
        if (curve == null) {
            throw new GmSSLException("Null EC curve");
        }
        Bytes.checkRange(input, offset, length);

        ByteReader in = new ByteReader(input, offset, length);
        ByteReader seq = Asn1Sequence.read(in);

        byte[] rBytes = Asn1Integer.read(seq);
        byte[] sBytes = Asn1Integer.read(seq);

        Asn1Sequence.requireFullyRead(seq);
        in.requireFullyRead();

        Uint256 r = uint256FromUnsignedBytes(rBytes, "r");
        Uint256 s = uint256FromUnsignedBytes(sBytes, "s");

        return new Sm2Signature(curve, r, s);
    }

    public static String encodeDerHex(Sm2Signature signature) {
        return Hex.encode(encodeDer(signature));
    }

    public static Sm2Signature decodeDerHex(String hex) {
        return decodeDer(Hex.decode(hex));
    }

    public static Sm2Signature decodeDerHex(EcCurve curve, String hex) {
        return decodeDer(curve, Hex.decode(hex));
    }

    public static String encodeDerBase64(Sm2Signature signature) {
        return Base64Util.encode(encodeDer(signature));
    }

    public static Sm2Signature decodeDerBase64(String base64) {
        return decodeDer(Base64Util.decode(base64));
    }

    public static Sm2Signature decodeDerBase64(EcCurve curve, String base64) {
        return decodeDer(curve, Base64Util.decode(base64));
    }

    private static Uint256 uint256FromUnsignedBytes(byte[] value, String name) {
        if (value == null || value.length == 0) {
            throw new GmSSLException("Invalid SM2 signature " + name);
        }
        if (value.length > Uint256.BYTE_SIZE) {
            throw new GmSSLException("SM2 signature " + name + " is too large");
        }

        byte[] buf = new byte[Uint256.BYTE_SIZE];

        try {
            System.arraycopy(value, 0, buf, Uint256.BYTE_SIZE - value.length, value.length);
            return Uint256.fromBytes(buf);
        } finally {
            Bytes.clear(buf);
        }
    }
}
