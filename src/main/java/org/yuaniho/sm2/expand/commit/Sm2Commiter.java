package org.yuaniho.sm2.expand.commit;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.SecureRandoms;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.ec.EcDraft;
import org.yuaniho.crypto.ec.EcMath;
import org.yuaniho.crypto.ec.EcPoint;
import org.yuaniho.crypto.ec.EcPointUtil;
import org.yuaniho.crypto.math.LIRandom;
import org.yuaniho.crypto.math.ModDraft;
import org.yuaniho.crypto.math.OrderMod;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.sm2.curve.Sm2Curve;
import org.yuaniho.sm2.curve.Sm2Precompute;
import org.yuaniho.sm2.curve.Sm2PrimeMod;
import org.yuaniho.sm3.Sm3Digest;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

public final class Sm2Commiter {
    private static final byte[] SEED =
            "GmSSL SM2 Pederson Commitment Generator H".getBytes(StandardCharsets.US_ASCII);
    private static final Uint256 P = Uint256.fromHex(
            "fffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff");
    private static final Uint256 B = Uint256.fromHex(
            "28e9fa9e9d9f5e344d5a9e4bcf6509a7f39789f515ab8f92ddbcbd414d940e93");
    private static final Sm2PrimeMod FIELD = new Sm2PrimeMod();

    private Sm2Commiter() {}

    public static Sm2Commitment commit(byte[] value) {
        return commit(toUint256(value), SecureRandoms.getDefault());
    }

    public static Sm2Commitment commit(byte[] value, SecureRandom random) {
        return commit(toUint256(value), random);
    }

    public static Sm2Commitment commit(Uint256 value) {
        return commit(value, SecureRandoms.getDefault());
    }

    public static Sm2Commitment commit(Uint256 value, SecureRandom random) {
        if (value == null || random == null) {
            throw new GmSSLException("Invalid SM2 commit input");
        }

        EcCurve curve = Sm2Curve.curve();
        OrderMod n = curve.order();
        EcDraft ecDraft = new EcDraft();
        ModDraft modDraft = new ModDraft();
        Uint256 x = Uint256.zero();
        Uint256 r = Uint256.zero();

        try {
            n.normalize(value, x, modDraft);
            LIRandom.nonZeroOrderElement(n, r, random);
            byte[] encoded = compute(curve, new Uint256[]{x}, r, ecDraft, modDraft);
            return new Sm2Commitment(encoded, r);
        } finally {
            x.clear();
            r.clear();
            ecDraft.clear();
            modDraft.clear();
        }
    }

    public static boolean open(byte[] value, Sm2Commitment commitment) {
        return open(toUint256(value), commitment);
    }

    public static boolean open(Uint256 value, Sm2Commitment commitment) {
        if (value == null || commitment == null) {
            throw new GmSSLException("Invalid SM2 commitment open input");
        }

        EcCurve curve = Sm2Curve.curve();
        EcDraft ecDraft = new EcDraft();
        ModDraft modDraft = new ModDraft();
        Uint256 x = Uint256.zero();

        try {
            curve.order().normalize(value, x, modDraft);
            return open(curve, new Uint256[]{x}, commitment, ecDraft, modDraft);
        } finally {
            x.clear();
            ecDraft.clear();
            modDraft.clear();
        }
    }

    public static boolean open(byte[] value, byte[] random, byte[] commitment) {
        return open(value, Sm2Commitment.of(commitment, random));
    }

    public static Sm2Commitment commitVector(byte[]... values) {
        return commitVector(toUint256Array(values), SecureRandoms.getDefault());
    }

    public static Sm2Commitment commitVector(byte[][] values, SecureRandom random) {
        return commitVector(toUint256Array(values), random);
    }

    public static Sm2Commitment commitVector(Uint256... values) {
        return commitVector(values, SecureRandoms.getDefault());
    }

    public static Sm2Commitment commitVector(Uint256[] values, SecureRandom random) {
        if (values == null || values.length == 0 || random == null) {
            throw new GmSSLException("Invalid SM2 vector commit input");
        }

        EcCurve curve = Sm2Curve.curve();
        OrderMod n = curve.order();
        EcDraft ecDraft = new EcDraft();
        ModDraft modDraft = new ModDraft();
        Uint256[] normalized = new Uint256[values.length];
        Uint256 r = Uint256.zero();

        try {
            for (int i = 0; i < values.length; i++) {
                if (values[i] == null) {
                    throw new GmSSLException("Invalid SM2 vector commit value");
                }
                normalized[i] = Uint256.zero();
                n.normalize(values[i], normalized[i], modDraft);
            }
            LIRandom.nonZeroOrderElement(n, r, random);
            byte[] encoded = compute(curve, normalized, r, ecDraft, modDraft);
            return new Sm2Commitment(encoded, r);
        } finally {
            clear(normalized);
            r.clear();
            ecDraft.clear();
            modDraft.clear();
        }
    }

    public static boolean openVector(Sm2Commitment commitment, byte[]... values) {
        return openVector(commitment, toUint256Array(values));
    }

    public static boolean openVector(Sm2Commitment commitment, Uint256... values) {
        if (commitment == null || values == null || values.length == 0) {
            throw new GmSSLException("Invalid SM2 vector commitment open input");
        }

        EcCurve curve = Sm2Curve.curve();
        OrderMod n = curve.order();
        EcDraft ecDraft = new EcDraft();
        ModDraft modDraft = new ModDraft();
        Uint256[] normalized = new Uint256[values.length];

        try {
            for (int i = 0; i < values.length; i++) {
                if (values[i] == null) {
                    throw new GmSSLException("Invalid SM2 vector commitment value");
                }
                normalized[i] = Uint256.zero();
                n.normalize(values[i], normalized[i], modDraft);
            }
            return open(curve, normalized, commitment, ecDraft, modDraft);
        } finally {
            clear(normalized);
            ecDraft.clear();
            modDraft.clear();
        }
    }

    private static boolean open(
            EcCurve curve,
            Uint256[] values,
            Sm2Commitment commitment,
            EcDraft ecDraft,
            ModDraft modDraft) {
        try {
            byte[] expected = compute(curve, values, commitment.randomRef(), ecDraft, modDraft);
            EcPoint left = EcPoint.infinity();
            EcPoint right = EcPoint.infinity();
            EcPointUtil.decode(curve, commitment.commitmentRef(), left, ecDraft);
            EcPointUtil.decode(curve, expected, right, ecDraft);
            EcMath.toAffine(curve, left, ecDraft);
            EcMath.toAffine(curve, right, ecDraft);
            return samePoint(left, right);
        } catch (GmSSLException e) {
            return false;
        }
    }

    private static byte[] compute(
            EcCurve curve,
            Uint256[] values,
            Uint256 random,
            EcDraft ecDraft,
            ModDraft modDraft) {
        if (values == null || values.length == 0 || random == null || random.isZero()) {
            throw new GmSSLException("Invalid SM2 commitment value");
        }

        EcPoint h = pointFromHash(SEED, modDraft);
        EcPoint valuePart = EcPoint.infinity();
        EcPoint randomPart = EcPoint.infinity();
        EcPoint result = EcPoint.infinity();

        Sm2Precompute.generatorMultiply(curve, random, randomPart, ecDraft);
        EcMath.scalarMultiply(curve, h, values[0], valuePart, ecDraft);
        EcMath.add(curve, randomPart, valuePart, result, ecDraft);

        for (int i = 1; i < values.length; i++) {
            byte[] hBytes = EcPointUtil.encodeRaw(curve, h, ecDraft);
            h = pointFromHash(hBytes, modDraft);
            EcMath.scalarMultiply(curve, h, values[i], valuePart, ecDraft);
            EcMath.add(curve, result, valuePart, result, ecDraft);
        }

        EcMath.toAffine(curve, result, ecDraft);
        return EcPointUtil.encodeCompressed(curve, result, ecDraft);
    }

    private static EcPoint pointFromHash(byte[] data, ModDraft draft) {
        if (data == null) {
            throw new GmSSLException("Invalid SM2 commitment point hash input");
        }

        byte[] current = Bytes.copy(data);
        byte[] digest = new byte[Sm3Digest.DIGEST_SIZE];
        Uint256 x = Uint256.zero();
        Uint256 y = Uint256.zero();

        try {
            while (true) {
                Sm3Digest sm3 = new Sm3Digest();
                sm3.update(current, 0, current.length);
                sm3.doFinal(digest, 0);

                x.setBytes(digest);
                if (x.compareTo(P) >= 0) {
                    x.subtract(P).clearOverflow();
                }

                if (recoverY(x, y, draft)) {
                    if (y.isOdd()) {
                        Sm2PrimeMod.negate(y, y);
                    }
                    return EcPoint.affine(x, y);
                }

                Bytes.clear(current);
                current = Bytes.copy(digest);
            }
        } finally {
            Bytes.clear(current);
            Bytes.clear(digest);
            x.clear();
            y.clear();
        }
    }

    private static boolean recoverY(Uint256 x, Uint256 y, ModDraft draft) {
        Uint256 x2 = Uint256.zero();
        Uint256 x3 = Uint256.zero();
        Uint256 threeX = Uint256.zero();
        Uint256 rhs = Uint256.zero();

        try {
            Sm2PrimeMod.square(x, x2);
            Sm2PrimeMod.multiply(x2, x, x3);

            Sm2PrimeMod.add(x, x, threeX);
            Sm2PrimeMod.add(threeX, x, threeX);

            Sm2PrimeMod.subtract(x3, threeX, rhs);
            Sm2PrimeMod.add(rhs, B, rhs);

            return FIELD.modSqrt(rhs, y, draft);
        } finally {
            x2.clear();
            x3.clear();
            threeX.clear();
            rhs.clear();
        }
    }

    private static Uint256 toUint256(byte[] value) {
        if (value == null || value.length != Uint256.BYTE_SIZE) {
            throw new GmSSLException("Invalid SM2 commitment value length");
        }
        return Uint256.fromBytes(value);
    }

    private static Uint256[] toUint256Array(byte[][] values) {
        if (values == null || values.length == 0) {
            throw new GmSSLException("Invalid SM2 vector commitment values");
        }

        Uint256[] out = new Uint256[values.length];
        for (int i = 0; i < values.length; i++) {
            out[i] = toUint256(values[i]);
        }
        return out;
    }

    private static boolean samePoint(EcPoint left, EcPoint right) {
        return left != null
                && right != null
                && left.isInfinity() == right.isInfinity()
                && left.x().equals(right.x())
                && left.y().equals(right.y());
    }

    private static void clear(Uint256[] values) {
        if (values == null) {
            return;
        }
        for (Uint256 value : values) {
            if (value != null) {
                value.clear();
            }
        }
    }
}
