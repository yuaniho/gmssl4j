package org.yuaniho.crypto.ec;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.math.Uint256;

import java.math.BigInteger;

public final class EcPointUtil {
    public static final int INFINITY_SIZE = 1;
    public static final int RAW_SIZE = 64;
    public static final int COMPRESSED_SIZE = 33;
    public static final int UNCOMPRESSED_SIZE = 65;

    private EcPointUtil() {}

    public static byte[] encodeUncompressed(EcCurve curve, EcPoint point, EcDraft workspace) {
        byte[] output = new byte[UNCOMPRESSED_SIZE];
        encodeUncompressed(curve, point, output, 0, workspace);
        return output;
    }

    public static byte[] encodeUncompressed(EcCurve curve, EcPoint point) {
        return encodeUncompressed(curve, point, new EcDraft());
    }

    public static int encodeUncompressed(EcCurve curve, EcPoint point, byte[] output, int offset) {
        return encodeUncompressed(curve, point, output, offset, new EcDraft());
    }

    public static int encodeUncompressed(EcCurve curve, EcPoint point, byte[] output, int offset, EcDraft workspace) {
        if (curve == null || point == null || workspace == null) {
            throw new GmSSLException("Invalid EC point encode input");
        }
        Bytes.checkRange(output, offset, UNCOMPRESSED_SIZE);

        if (point.isInfinity()) {
            output[offset] = 0;
            return INFINITY_SIZE;
        }

        EcPoint p = workspace.p0.set(point);
        EcMath.toAffine(curve, p, workspace);

        output[offset] = 0x04;
        p.x().toBytes(output, offset + 1);
        p.y().toBytes(output, offset + 1 + Uint256.BYTE_SIZE);
        return UNCOMPRESSED_SIZE;
    }

    public static byte[] encodeRaw(EcCurve curve, EcPoint point, EcDraft workspace) {
        byte[] output = new byte[RAW_SIZE];
        encodeRaw(curve, point, output, 0, workspace);
        return output;
    }

    public static byte[] encodeRaw(EcCurve curve, EcPoint point) {
        return encodeRaw(curve, point, new EcDraft());
    }

    public static int encodeRaw(EcCurve curve, EcPoint point, byte[] output, int offset) {
        return encodeRaw(curve, point, output, offset, new EcDraft());
    }

    public static int encodeRaw(EcCurve curve, EcPoint point, byte[] output, int offset, EcDraft workspace) {
        if (curve == null || point == null || workspace == null) {
            throw new GmSSLException("Invalid EC point encode input");
        }
        if (point.isInfinity()) {
            throw new GmSSLException("Cannot raw-encode EC point at infinity");
        }
        Bytes.checkRange(output, offset, RAW_SIZE);

        EcPoint p = workspace.p0.set(point);
        EcMath.toAffine(curve, p, workspace);
        p.x().toBytes(output, offset);
        p.y().toBytes(output, offset + Uint256.BYTE_SIZE);
        return RAW_SIZE;
    }

    public static byte[] encodeCompressed(EcCurve curve, EcPoint point, EcDraft workspace) {
        byte[] output = new byte[COMPRESSED_SIZE];
        int size = encodeCompressed(curve, point, output, 0, workspace);
        if (size == output.length) {
            return output;
        }
        byte[] infinity = new byte[INFINITY_SIZE];
        infinity[0] = output[0];
        return infinity;
    }

    public static byte[] encodeCompressed(EcCurve curve, EcPoint point) {
        return encodeCompressed(curve, point, new EcDraft());
    }

    public static int encodeCompressed(EcCurve curve, EcPoint point, byte[] output, int offset) {
        return encodeCompressed(curve, point, output, offset, new EcDraft());
    }

    public static int encodeCompressed(EcCurve curve, EcPoint point, byte[] output, int offset, EcDraft workspace) {
        if (curve == null || point == null || workspace == null) {
            throw new GmSSLException("Invalid EC point encode input");
        }
        Bytes.checkRange(output, offset, COMPRESSED_SIZE);

        if (point.isInfinity()) {
            output[offset] = 0;
            return INFINITY_SIZE;
        }

        EcPoint p = workspace.p0.set(point);
        EcMath.toAffine(curve, p, workspace);
        output[offset] = (byte) (p.y().isOdd() ? 0x03 : 0x02);
        p.x().toBytes(output, offset + 1);
        return COMPRESSED_SIZE;
    }

    public static EcPoint decode(EcCurve curve, byte[] input, EcPoint out, EcDraft workspace) {
        if (input == null) {
            throw new GmSSLException("Null EC point encoding");
        }
        return decode(curve, input, 0, input.length, out, workspace);
    }

    public static EcPoint decode(EcCurve curve, byte[] input, EcPoint out) {
        return decode(curve, input, out, new EcDraft());
    }

    public static EcPoint decode(EcCurve curve, ByteSlice input, EcPoint out) {
        return decode(curve, input, out, new EcDraft());
    }

    public static EcPoint decode(EcCurve curve, ByteSlice input, EcPoint out, EcDraft workspace) {
        if (input == null) {
            throw new GmSSLException("Null EC point encoding");
        }
        return decode(curve, input.data(), input.offset(), input.length(), out, workspace);
    }

    public static EcPoint decode(EcCurve curve, byte[] input, int offset, int length, EcPoint out) {
        return decode(curve, input, offset, length, out, new EcDraft());
    }

    public static EcPoint decode(EcCurve curve, byte[] input, int offset, int length, EcPoint out, EcDraft workspace) {
        if (curve == null || out == null || workspace == null) {
            throw new GmSSLException("Invalid EC point decode input");
        }
        Bytes.checkRange(input, offset, length);

        if (length == INFINITY_SIZE && input[offset] == 0) {
            return out.setInfinity();
        }
        if (length == RAW_SIZE) {
            return decodeRaw(curve, input, offset, out, workspace);
        }
        if (length == COMPRESSED_SIZE && (input[offset] == 0x02 || input[offset] == 0x03)) {
            return decodeCompressed(curve, input, offset, out, workspace);
        }
        if (length != UNCOMPRESSED_SIZE || input[offset] != 0x04) {
            throw new GmSSLException("Unsupported EC point encoding");
        }

        Uint256 x = workspace.t0.set(Uint256.fromBytes(input, offset + 1));
        Uint256 y = workspace.t1.set(Uint256.fromBytes(input, offset + 1 + Uint256.BYTE_SIZE));
        if (x.compareTo(curve.p.limb(0), curve.p.limb(1), curve.p.limb(2), curve.p.limb(3)) >= 0
                || y.compareTo(curve.p.limb(0), curve.p.limb(1), curve.p.limb(2), curve.p.limb(3)) >= 0) {
            throw new GmSSLException("EC point coordinate out of range");
        }

        out.setAffine(x, y);
        if (!EcMath.isOnCurve(curve, out, workspace)) {
            out.setInfinity();
            throw new GmSSLException("EC point is not on curve");
        }

        return out;
    }

    public static EcPoint decodeRaw(EcCurve curve, byte[] input, EcPoint out, EcDraft workspace) {
        if (input == null) {
            throw new GmSSLException("Null EC point encoding");
        }
        return decodeRaw(curve, input, 0, out, workspace);
    }

    public static EcPoint decodeRaw(EcCurve curve, byte[] input, EcPoint out) {
        return decodeRaw(curve, input, out, new EcDraft());
    }

    public static EcPoint decodeRaw(EcCurve curve, ByteSlice input, EcPoint out) {
        return decodeRaw(curve, input, out, new EcDraft());
    }

    public static EcPoint decodeRaw(EcCurve curve, ByteSlice input, EcPoint out, EcDraft workspace) {
        if (input == null) {
            throw new GmSSLException("Null EC point encoding");
        }
        if (input.length() != RAW_SIZE) {
            throw new GmSSLException("Invalid raw EC point encoding length");
        }
        return decodeRaw(curve, input.data(), input.offset(), out, workspace);
    }

    public static EcPoint decodeRaw(EcCurve curve, byte[] input, int offset, EcPoint out, EcDraft workspace) {
        if (curve == null || out == null || workspace == null) {
            throw new GmSSLException("Invalid EC point decode input");
        }
        Bytes.checkRange(input, offset, RAW_SIZE);
        Uint256 x = workspace.t0.set(Uint256.fromBytes(input, offset));
        Uint256 y = workspace.t1.set(Uint256.fromBytes(input, offset + Uint256.BYTE_SIZE));
        setCheckedAffine(curve, x, y, out, workspace);
        return out;
    }

    public static EcPoint decodeCompressed(EcCurve curve, byte[] input, EcPoint out, EcDraft workspace) {
        if (input == null) {
            throw new GmSSLException("Null EC point encoding");
        }
        return decodeCompressed(curve, input, 0, out, workspace);
    }

    public static EcPoint decodeCompressed(EcCurve curve, byte[] input, EcPoint out) {
        return decodeCompressed(curve, input, out, new EcDraft());
    }

    public static EcPoint decodeCompressed(EcCurve curve, ByteSlice input, EcPoint out) {
        return decodeCompressed(curve, input, out, new EcDraft());
    }

    public static EcPoint decodeCompressed(EcCurve curve, ByteSlice input, EcPoint out, EcDraft workspace) {
        if (input == null) {
            throw new GmSSLException("Null EC point encoding");
        }
        if (input.length() != COMPRESSED_SIZE) {
            throw new GmSSLException("Invalid compressed EC point encoding length");
        }
        return decodeCompressed(curve, input.data(), input.offset(), out, workspace);
    }

    public static EcPoint decodeCompressed(EcCurve curve, byte[] input, int offset, EcPoint out, EcDraft workspace) {
        if (curve == null || out == null || workspace == null) {
            throw new GmSSLException("Invalid EC point decode input");
        }
        Bytes.checkRange(input, offset, COMPRESSED_SIZE);
        int prefix = input[offset] & 0xff;
        if (prefix != 0x02 && prefix != 0x03) {
            throw new GmSSLException("Unsupported EC compressed point encoding");
        }

        Uint256 x = workspace.t0.set(Uint256.fromBytes(input, offset + 1));
        checkCoordinateRange(curve, x);

        Uint256 xx = curve.field.square(x, workspace.t1, workspace.mod);
        Uint256 rhs = curve.field.multiply(xx, x, workspace.t2, workspace.mod);
        Uint256 ax = curve.field.multiply(curve.a, x, workspace.t3, workspace.mod);
        curve.field.add(rhs, ax, workspace.mod);
        curve.field.add(rhs, curve.b, workspace.mod);

        BigInteger p = toBigInteger(curve.p);
        BigInteger yBig = sqrtModPrime(toBigInteger(rhs), p);
        if (yBig == null) {
            throw new GmSSLException("Invalid EC compressed point");
        }
        if (yBig.testBit(0) != (prefix == 0x03)) {
            yBig = p.subtract(yBig);
        }

        Uint256 y = workspace.t4.set(fromBigInteger(yBig));
        setCheckedAffine(curve, x, y, out, workspace);
        return out;
    }

    private static void setCheckedAffine(EcCurve curve, Uint256 x, Uint256 y, EcPoint out, EcDraft workspace) {
        checkCoordinateRange(curve, x);
        checkCoordinateRange(curve, y);
        out.setAffine(x, y);
        if (!EcMath.isOnCurve(curve, out, workspace)) {
            out.setInfinity();
            throw new GmSSLException("EC point is not on curve");
        }
    }

    private static void checkCoordinateRange(EcCurve curve, Uint256 value) {
        if (value.compareTo(curve.p.limb(0), curve.p.limb(1), curve.p.limb(2), curve.p.limb(3)) >= 0) {
            throw new GmSSLException("EC point coordinate out of range");
        }
    }

    private static BigInteger sqrtModPrime(BigInteger n, BigInteger p) {
        n = n.mod(p);
        if (n.signum() == 0) {
            return BigInteger.ZERO;
        }
        if (!n.modPow(p.subtract(BigInteger.ONE).shiftRight(1), p).equals(BigInteger.ONE)) {
            return null;
        }
        if (p.testBit(0) && p.testBit(1)) {
            return n.modPow(p.add(BigInteger.ONE).shiftRight(2), p);
        }

        BigInteger q = p.subtract(BigInteger.ONE);
        int s = q.getLowestSetBit();
        q = q.shiftRight(s);

        BigInteger z = BigInteger.TWO;
        while (z.modPow(p.subtract(BigInteger.ONE).shiftRight(1), p).equals(BigInteger.ONE)) {
            z = z.add(BigInteger.ONE);
        }

        BigInteger m = BigInteger.valueOf(s);
        BigInteger c = z.modPow(q, p);
        BigInteger t = n.modPow(q, p);
        BigInteger r = n.modPow(q.add(BigInteger.ONE).shiftRight(1), p);
        while (!t.equals(BigInteger.ONE)) {
            int i = 1;
            BigInteger t2i = t.multiply(t).mod(p);
            while (!t2i.equals(BigInteger.ONE)) {
                t2i = t2i.multiply(t2i).mod(p);
                i++;
                if (i >= m.intValue()) {
                    return null;
                }
            }
            BigInteger b = c.modPow(BigInteger.ONE.shiftLeft(m.intValue() - i - 1), p);
            m = BigInteger.valueOf(i);
            c = b.multiply(b).mod(p);
            t = t.multiply(c).mod(p);
            r = r.multiply(b).mod(p);
        }
        return r;
    }

    private static BigInteger toBigInteger(Uint256 value) {
        return new BigInteger(1, value.toBytes());
    }

    private static Uint256 fromBigInteger(BigInteger value) {
        byte[] bytes = value.toByteArray();
        byte[] fixed = new byte[Uint256.BYTE_SIZE];
        int copyLen = Math.min(bytes.length, fixed.length);
        System.arraycopy(bytes, bytes.length - copyLen, fixed, fixed.length - copyLen, copyLen);
        return Uint256.fromBytes(fixed);
    }
}
