package org.yuaniho.sm2.cipher;

import org.yuaniho.sm2.curve.Sm2Curve;
import org.yuaniho.asn1.Asn1Integer;
import org.yuaniho.asn1.Asn1OctetString;
import org.yuaniho.asn1.Asn1Sequence;
import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.ec.EcDraft;
import org.yuaniho.crypto.ec.EcMath;
import org.yuaniho.crypto.ec.EcPoint;
import org.yuaniho.crypto.ec.EcPointUtil;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.sm3.Sm3Digest;

final class Sm2CiphertextUtil {
    private Sm2CiphertextUtil() {}

    static int encodedDerSize(Sm2Ciphertext ciphertext) {
        if (ciphertext == null) {
            throw new GmSSLException("Null SM2 ciphertext");
        }

        byte[] x = null;
        byte[] y = null;

        try {
            EcPoint c1 = ciphertext.c1Ref();
            x = c1.x().toBytes();
            y = c1.y().toBytes();

            int contentLen = Asn1Integer.encodedSize(x)
                    + Asn1Integer.encodedSize(y)
                    + Asn1OctetString.encodedSize(ciphertext.c3Ref().length)
                    + Asn1OctetString.encodedSize(ciphertext.c2Ref().length);

            return Asn1Sequence.encodedSize(contentLen);
        } finally {
            Bytes.clear(x);
            Bytes.clear(y);
        }
    }

    static byte[] encodeDer(Sm2Ciphertext ciphertext) {
        int size = encodedDerSize(ciphertext);
        byte[] output = new byte[size];
        encodeDer(ciphertext, output, 0);
        return output;
    }

    static int encodeDer(Sm2Ciphertext ciphertext, byte[] output, int offset) {
        if (ciphertext == null) {
            throw new GmSSLException("Null SM2 ciphertext");
        }

        int size = encodedDerSize(ciphertext);
        Bytes.checkRange(output, offset, size);

        byte[] x = null;
        byte[] y = null;

        try {
            EcPoint c1 = ciphertext.c1Ref();
            x = c1.x().toBytes();
            y = c1.y().toBytes();
            byte[] c2 = ciphertext.c2Ref();
            byte[] c3 = ciphertext.c3Ref();

            int contentLen = Asn1Integer.encodedSize(x)
                    + Asn1Integer.encodedSize(y)
                    + Asn1OctetString.encodedSize(c3.length)
                    + Asn1OctetString.encodedSize(c2.length);

            ByteWriter out = new ByteWriter(output, offset, size);

            Asn1Sequence.writeHeader(contentLen, out);
            Asn1Integer.write(x, out);
            Asn1Integer.write(y, out);
            Asn1OctetString.write(c3, out);
            Asn1OctetString.write(c2, out);

            out.requireFullyWritten();
            return size;
        } finally {
            Bytes.clear(x);
            Bytes.clear(y);
        }
    }

    static Sm2Ciphertext decodeDer(byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null SM2 ciphertext encoding");
        }
        return decodeDer(Sm2Curve.curve(), input, 0, input.length);
    }

    static Sm2Ciphertext decodeDer(EcCurve curve, byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null SM2 ciphertext encoding");
        }
        return decodeDer(curve, input, 0, input.length);
    }

    static Sm2Ciphertext decodeDer(EcCurve curve, byte[] input, int offset, int length) {
        return readDer(curve, input, offset, length).toCiphertext();
    }

    static Sm2CiphertextView readDer(EcCurve curve, byte[] input, int offset, int length) {
        if (curve == null) {
            throw new GmSSLException("Null EC curve");
        }

        Bytes.checkRange(input, offset, length);

        ByteReader in = new ByteReader(input, offset, length);
        ByteReader seq = Asn1Sequence.read(in);

        byte[] xBytes = Asn1Integer.read(seq);
        byte[] yBytes = Asn1Integer.read(seq);
        ByteSlice c3 = Asn1OctetString.read(seq);
        ByteSlice c2 = Asn1OctetString.read(seq);

        Asn1Sequence.requireFullyRead(seq);
        in.requireFullyRead();

        checkCiphertextContent(c2, c3);

        try {
            Uint256 x = coordinateFromUnsignedBytes(curve, xBytes, "xCoordinate");
            Uint256 y = coordinateFromUnsignedBytes(curve, yBytes, "yCoordinate");

            EcPoint c1 = EcPoint.affine(x, y);
            validateCipherPoint(curve, c1);

            return new Sm2CiphertextView(curve, c1, c2, c3);
        } finally {
            Bytes.clear(xBytes);
            Bytes.clear(yBytes);
        }
    }

    static byte[] encode(Sm2Ciphertext ciphertext, Sm2CipherTextFormat format) {
        if (ciphertext == null || format == null) {
            throw new GmSSLException("Invalid SM2 ciphertext encode input");
        }
        byte[] c2 = ciphertext.c2Ref();
        byte[] output = new byte[EcPointUtil.UNCOMPRESSED_SIZE + c2.length + Sm3Digest.DIGEST_SIZE];
        encode(ciphertext, format, output, 0);
        return output;
    }

    static int encode(
            Sm2Ciphertext ciphertext,
            Sm2CipherTextFormat format,
            byte[] output,
            int offset) {
        if (ciphertext == null || format == null) {
            throw new GmSSLException("Invalid SM2 ciphertext encode input");
        }
        byte[] c2 = ciphertext.c2Ref();
        byte[] c3 = ciphertext.c3Ref();
        int total = EcPointUtil.UNCOMPRESSED_SIZE + c2.length + Sm3Digest.DIGEST_SIZE;
        Bytes.checkRange(output, offset, total);

        EcPointUtil.encodeUncompressed(ciphertext.curve(), ciphertext.c1Ref(), output, offset, new EcDraft());
        writeCiphertextBody(c2, 0, c2.length, c3, 0, output, offset, format);
        return total;
    }

    static Sm2Ciphertext decodeC1C3C2(byte[] input) {
        return decode(Sm2Curve.curve(), input, Sm2CipherTextFormat.C1C3C2);
    }

    static Sm2Ciphertext decodeC1C2C3(byte[] input) {
        return decode(Sm2Curve.curve(), input, Sm2CipherTextFormat.C1C2C3);
    }

    static Sm2Ciphertext decode(EcCurve curve, byte[] input, Sm2CipherTextFormat format) {
        if (input == null) {
            throw new GmSSLException("Null SM2 ciphertext encoding");
        }
        return decode(curve, input, 0, input.length, format);
    }

    static Sm2Ciphertext decode(
            EcCurve curve,
            byte[] input,
            int offset,
            int length,
            Sm2CipherTextFormat format) {
        return read(curve, input, offset, length, format).toCiphertext();
    }

    static Sm2CiphertextView read(
            EcCurve curve,
            byte[] input,
            int offset,
            int length,
            Sm2CipherTextFormat format) {
        if (curve == null || format == null) {
            throw new GmSSLException("Invalid SM2 ciphertext decode input");
        }
        if (length <= EcPointUtil.UNCOMPRESSED_SIZE + Sm3Digest.DIGEST_SIZE) {
            throw new GmSSLException("Invalid SM2 ciphertext length");
        }
        Bytes.checkRange(input, offset, length);

        EcPoint c1 = EcPoint.infinity();
        EcPointUtil.decode(curve, input, offset, EcPointUtil.UNCOMPRESSED_SIZE, c1, new EcDraft());
        validateCipherPoint(curve, c1);

        int c2Len = length - EcPointUtil.UNCOMPRESSED_SIZE - Sm3Digest.DIGEST_SIZE;
        int c2Offset = c2Offset(offset, c2Len, format);
        int c3Offset = c3Offset(offset, c2Len, format);

        return new Sm2CiphertextView(
                curve,
                c1,
                new ByteSlice(input, c2Offset, c2Len),
                new ByteSlice(input, c3Offset, Sm3Digest.DIGEST_SIZE));
    }

    static void writeCiphertextBody(
            byte[] c2,
            int c2Offset,
            int c2Length,
            byte[] c3,
            int c3Offset,
            byte[] output,
            int outputOffset,
            Sm2CipherTextFormat format) {
        Bytes.checkRange(c2, c2Offset, c2Length);
        Bytes.checkRange(c3, c3Offset, Sm3Digest.DIGEST_SIZE);
        Bytes.checkRange(output, outputOffset, EcPointUtil.UNCOMPRESSED_SIZE + c2Length + Sm3Digest.DIGEST_SIZE);
        if (format == null) {
            throw new GmSSLException("Invalid SM2 ciphertext format");
        }

        if (format == Sm2CipherTextFormat.C1C3C2) {
            System.arraycopy(c3, c3Offset, output, outputOffset + EcPointUtil.UNCOMPRESSED_SIZE, Sm3Digest.DIGEST_SIZE);
            System.arraycopy(c2, c2Offset, output,
                    outputOffset + EcPointUtil.UNCOMPRESSED_SIZE + Sm3Digest.DIGEST_SIZE,
                    c2Length);
            return;
        }

        System.arraycopy(c2, c2Offset, output, outputOffset + EcPointUtil.UNCOMPRESSED_SIZE, c2Length);
        System.arraycopy(c3, c3Offset, output,
                outputOffset + EcPointUtil.UNCOMPRESSED_SIZE + c2Length,
                Sm3Digest.DIGEST_SIZE);
    }

    static void validateCipherPoint(EcCurve curve, EcPoint point) {
        EcDraft draft = new EcDraft();
        if (!EcMath.isValidPublicPoint(curve, point, draft)) {
            throw new GmSSLException("Invalid SM2 ciphertext point");
        }
        EcMath.toAffine(curve, point, draft);
    }

    static int c2Offset(int offset, int c2Len, Sm2CipherTextFormat format) {
        if (format == Sm2CipherTextFormat.C1C3C2) {
            return offset + EcPointUtil.UNCOMPRESSED_SIZE + Sm3Digest.DIGEST_SIZE;
        }
        return offset + EcPointUtil.UNCOMPRESSED_SIZE;
    }

    static int c3Offset(int offset, int c2Len, Sm2CipherTextFormat format) {
        if (format == Sm2CipherTextFormat.C1C3C2) {
            return offset + EcPointUtil.UNCOMPRESSED_SIZE;
        }
        return offset + EcPointUtil.UNCOMPRESSED_SIZE + c2Len;
    }

    private static void checkCiphertextContent(ByteSlice c2, ByteSlice c3) {
        if (c3.length() != Sm3Digest.DIGEST_SIZE) {
            throw new GmSSLException("Invalid SM2 ciphertext C3 length");
        }
        if (c2.isEmpty()) {
            throw new GmSSLException("Invalid SM2 ciphertext C2 length");
        }
    }

    private static Uint256 coordinateFromUnsignedBytes(EcCurve curve, byte[] value, String name) {
        if (value == null || value.length == 0) {
            throw new GmSSLException("Invalid SM2 ciphertext " + name);
        }
        if (value.length > Uint256.BYTE_SIZE) {
            throw new GmSSLException("SM2 ciphertext " + name + " is too large");
        }

        byte[] buf = new byte[Uint256.BYTE_SIZE];

        try {
            System.arraycopy(value, 0, buf, Uint256.BYTE_SIZE - value.length, value.length);

            Uint256 coordinate = Uint256.fromBytes(buf);

            checkCoordinateRange(curve, coordinate, name);

            return coordinate;
        } finally {
            Bytes.clear(buf);
        }
    }

    private static void checkCoordinateRange(EcCurve curve, Uint256 coordinate, String name) {
        Uint256 p = curve.p();

        try {
            if (coordinate.compareTo(p) >= 0) {
                throw new GmSSLException("SM2 ciphertext " + name + " out of range");
            }
        } finally {
            p.clear();
        }
    }
}
