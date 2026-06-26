package org.yuaniho.sm9.base;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.sm9.math.Fp;
import org.yuaniho.sm9.math.Fp12;
import org.yuaniho.sm9.math.Fp2;
import org.yuaniho.sm9.math.Fp4;
import org.yuaniho.sm9.math.G1Point;
import org.yuaniho.sm9.math.G2Point;
import org.yuaniho.crypto.math.Uint256;

public final class Sm9Encoding {
    public static final int SCALAR_SIZE = Fp.BYTE_SIZE;
    public static final int G1_UNCOMPRESSED_SIZE = 1 + Fp.BYTE_SIZE * 2;
    public static final int G2_UNCOMPRESSED_SIZE = 1 + Fp.BYTE_SIZE * 4;
    public static final int FP12_SIZE = Fp.BYTE_SIZE * 12;

    private static final byte UNCOMPRESSED = 0x04;

    private Sm9Encoding() {}

    public static byte[] scalarToBytes(Uint256 value) {
        if (value == null) {
            throw new GmSSLException("Null SM9 scalar");
        }
        return value.toBytes();
    }

    public static byte[] g1ToBytes(G1Point point) {
        byte[] output = new byte[G1_UNCOMPRESSED_SIZE];
        g1ToBytes(point, output, 0);
        return output;
    }

    public static int g1ToBytes(G1Point point, byte[] output, int offset) {
        if (point == null || point.isInfinity()) {
            throw new GmSSLException("Invalid SM9 G1 point");
        }
        Bytes.checkRange(output, offset, G1_UNCOMPRESSED_SIZE);

        output[offset] = UNCOMPRESSED;
        copy(point.x().toBytes(), output, offset + 1);
        copy(point.y().toBytes(), output, offset + 1 + Fp.BYTE_SIZE);
        return G1_UNCOMPRESSED_SIZE;
    }

    public static G1Point g1FromBytes(byte[] input, int offset) {
        Bytes.checkRange(input, offset, G1_UNCOMPRESSED_SIZE);
        if (input[offset] != UNCOMPRESSED) {
            throw new GmSSLException("Unsupported SM9 G1 point format");
        }

        Fp x = Fp.fromBytes(input, offset + 1);
        Fp y = Fp.fromBytes(input, offset + 1 + Fp.BYTE_SIZE);
        G1Point point = new G1Point(x, y);
        if (!point.isOnCurve()) {
            throw new GmSSLException("SM9 G1 point is not on curve");
        }
        return point;
    }

    public static byte[] g2ToBytes(G2Point point) {
        if (point == null || point.isInfinity()) {
            throw new GmSSLException("Invalid SM9 G2 point");
        }
        G2Point affine = point.toAffine();
        byte[] output = new byte[G2_UNCOMPRESSED_SIZE];
        output[0] = UNCOMPRESSED;
        int offset = 1;
        offset += fp2ToBytes(affine.x(), output, offset);
        fp2ToBytes(affine.y(), output, offset);
        return output;
    }

    public static G2Point g2FromBytes(byte[] input, int offset) {
        Bytes.checkRange(input, offset, G2_UNCOMPRESSED_SIZE);
        if (input[offset] != UNCOMPRESSED) {
            throw new GmSSLException("Unsupported SM9 G2 point format");
        }

        Fp2 x = fp2FromBytes(input, offset + 1);
        Fp2 y = fp2FromBytes(input, offset + 1 + Fp.BYTE_SIZE * 2);
        G2Point point = new G2Point(x, y);
        if (!point.isOnCurve()) {
            throw new GmSSLException("SM9 G2 point is not on curve");
        }
        return point;
    }

    public static byte[] fp12ToBytes(Fp12 value) {
        if (value == null) {
            throw new GmSSLException("Null SM9 fp12 value");
        }
        byte[] output = new byte[FP12_SIZE];
        int offset = 0;
        offset += fp4ToBytes(value.c2(), output, offset);
        offset += fp4ToBytes(value.c1(), output, offset);
        fp4ToBytes(value.c0(), output, offset);
        return output;
    }

    private static int fp4ToBytes(Fp4 value, byte[] output, int offset) {
        offset += fp2ToBytes(value.c1(), output, offset);
        fp2ToBytes(value.c0(), output, offset);
        return Fp.BYTE_SIZE * 4;
    }

    private static int fp2ToBytes(Fp2 value, byte[] output, int offset) {
        copy(value.c1().toBytes(), output, offset);
        copy(value.c0().toBytes(), output, offset + Fp.BYTE_SIZE);
        return Fp.BYTE_SIZE * 2;
    }

    private static Fp2 fp2FromBytes(byte[] input, int offset) {
        Fp c1 = Fp.fromBytes(input, offset);
        Fp c0 = Fp.fromBytes(input, offset + Fp.BYTE_SIZE);
        return new Fp2(c0, c1);
    }

    private static void copy(byte[] source, byte[] output, int offset) {
        System.arraycopy(source, 0, output, offset, source.length);
    }
}
