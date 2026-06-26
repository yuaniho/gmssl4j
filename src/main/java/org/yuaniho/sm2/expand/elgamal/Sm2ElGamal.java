package org.yuaniho.sm2.expand.elgamal;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.SecureRandoms;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.ec.EcDraft;
import org.yuaniho.crypto.ec.EcMath;
import org.yuaniho.crypto.ec.EcPoint;
import org.yuaniho.crypto.math.LIRandom;
import org.yuaniho.crypto.math.ModDraft;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.sm2.curve.Sm2Precompute;
import org.yuaniho.sm2.curve.Sm2PrimeMod;
import org.yuaniho.sm2.key.Sm2PrivateKey;
import org.yuaniho.sm2.key.Sm2PublicKey;

import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;

public final class Sm2ElGamal {
    private static final long UINT32_MAX = 0xffffffffL;
    private static final int BABY_STEP_SIZE = 1 << 16;

    private Sm2ElGamal() {}

    public static Sm2ElGamalCiphertext encrypt(Sm2PublicKey publicKey, int value) {
        return encrypt(publicKey, Integer.toUnsignedLong(value), SecureRandoms.getDefault());
    }

    public static Sm2ElGamalCiphertext encrypt(Sm2PublicKey publicKey, int value, SecureRandom random) {
        return encrypt(publicKey, Integer.toUnsignedLong(value), random);
    }

    public static Sm2ElGamalCiphertext encrypt(Sm2PublicKey publicKey, long value) {
        return encrypt(publicKey, value, SecureRandoms.getDefault());
    }

    public static Sm2ElGamalCiphertext encrypt(Sm2PublicKey publicKey, long value, SecureRandom random) {
        checkEncryptInput(publicKey, value, random);

        EcCurve curve = publicKey.curve();
        EcDraft draft = new EcDraft();
        Uint256 k = Uint256.zero();
        Uint256 m = uint32(value);
        EcPoint c1 = EcPoint.infinity();
        EcPoint kP = EcPoint.infinity();
        EcPoint mG = EcPoint.infinity();
        EcPoint c2 = EcPoint.infinity();

        try {
            LIRandom.nonZeroOrderElement(curve.order(), k, random);
            Sm2Precompute.generatorMultiply(curve, k, c1, draft);
            EcMath.scalarMultiply(curve, publicKey.pointRef(), k, kP, draft);
            Sm2Precompute.generatorMultiply(curve, m, mG, draft);
            EcMath.add(curve, kP, mG, c2, draft);
            EcMath.toAffine(curve, c1, draft);
            EcMath.toAffine(curve, c2, draft);
            return new Sm2ElGamalCiphertext(curve, c1, c2);
        } finally {
            k.clear();
            m.clear();
            c1.clear();
            kP.clear();
            mG.clear();
            c2.clear();
            draft.clear();
        }
    }

    public static long decrypt(Sm2PrivateKey privateKey, Sm2ElGamalCiphertext ciphertext) {
        if (privateKey == null || ciphertext == null || privateKey.curve() != ciphertext.curve()) {
            throw new GmSSLException("Invalid SM2 ElGamal decrypt input");
        }

        EcCurve curve = privateKey.curve();
        EcDraft draft = new EcDraft();
        EcPoint dC1 = EcPoint.infinity();
        EcPoint m = EcPoint.infinity();

        try {
            EcMath.scalarMultiply(curve, ciphertext.c1Ref(), privateKey.valueRef(), dC1, draft);
            subtract(curve, ciphertext.c2Ref(), dC1, m, draft);
            EcMath.toAffine(curve, m, draft);
            return DecryptTable.get().solve(curve, m, draft);
        } finally {
            dC1.clear();
            m.clear();
            draft.clear();
        }
    }

    public static byte[] encryptDer(Sm2PublicKey publicKey, int value) {
        return Sm2ElGamalCiphertextUtil.encodeDer(encrypt(publicKey, value));
    }

    public static byte[] encryptDer(Sm2PublicKey publicKey, long value) {
        return Sm2ElGamalCiphertextUtil.encodeDer(encrypt(publicKey, value));
    }

    public static byte[] encryptDer(Sm2PublicKey publicKey, int value, SecureRandom random) {
        return Sm2ElGamalCiphertextUtil.encodeDer(encrypt(publicKey, value, random));
    }

    public static byte[] encryptDer(Sm2PublicKey publicKey, long value, SecureRandom random) {
        return Sm2ElGamalCiphertextUtil.encodeDer(encrypt(publicKey, value, random));
    }

    public static long decryptDer(Sm2PrivateKey privateKey, byte[] der) {
        if (privateKey == null || der == null) {
            throw new GmSSLException("Invalid SM2 ElGamal decrypt DER input");
        }
        return decrypt(privateKey, Sm2ElGamalCiphertextUtil.decodeDer(privateKey.curve(), der));
    }

    public static Sm2ElGamalCiphertext add(
            Sm2PublicKey publicKey,
            Sm2ElGamalCiphertext a,
            Sm2ElGamalCiphertext b) {
        return add(publicKey, a, b, SecureRandoms.getDefault());
    }

    public static Sm2ElGamalCiphertext add(
            Sm2PublicKey publicKey,
            Sm2ElGamalCiphertext a,
            Sm2ElGamalCiphertext b,
            SecureRandom random) {
        checkHomInput(publicKey, a, b, random);
        return rerandomize(publicKey, pointAdd(publicKey.curve(), a.c1Ref(), b.c1Ref()),
                pointAdd(publicKey.curve(), a.c2Ref(), b.c2Ref()), random);
    }

    public static Sm2ElGamalCiphertext subtract(
            Sm2PublicKey publicKey,
            Sm2ElGamalCiphertext a,
            Sm2ElGamalCiphertext b) {
        return subtract(publicKey, a, b, SecureRandoms.getDefault());
    }

    public static Sm2ElGamalCiphertext subtract(
            Sm2PublicKey publicKey,
            Sm2ElGamalCiphertext a,
            Sm2ElGamalCiphertext b,
            SecureRandom random) {
        checkHomInput(publicKey, a, b, random);
        return rerandomize(publicKey, pointSubtract(publicKey.curve(), a.c1Ref(), b.c1Ref()),
                pointSubtract(publicKey.curve(), a.c2Ref(), b.c2Ref()), random);
    }

    public static Sm2ElGamalCiphertext negate(Sm2PublicKey publicKey, Sm2ElGamalCiphertext a) {
        return negate(publicKey, a, SecureRandoms.getDefault());
    }

    public static Sm2ElGamalCiphertext negate(
            Sm2PublicKey publicKey,
            Sm2ElGamalCiphertext a,
            SecureRandom random) {
        checkHomInput(publicKey, a, random);
        return rerandomize(publicKey, pointNegate(publicKey.curve(), a.c1Ref()),
                pointNegate(publicKey.curve(), a.c2Ref()), random);
    }

    public static Sm2ElGamalCiphertext multiply(
            Sm2PublicKey publicKey,
            Sm2ElGamalCiphertext a,
            Uint256 scalar) {
        return multiply(publicKey, a, scalar, SecureRandoms.getDefault());
    }

    public static Sm2ElGamalCiphertext multiply(
            Sm2PublicKey publicKey,
            Sm2ElGamalCiphertext a,
            Uint256 scalar,
            SecureRandom random) {
        if (scalar == null) {
            throw new GmSSLException("Invalid SM2 ElGamal scalar");
        }
        checkHomInput(publicKey, a, random);

        EcCurve curve = publicKey.curve();
        EcDraft draft = new EcDraft();
        EcPoint c1 = EcPoint.infinity();
        EcPoint c2 = EcPoint.infinity();

        try {
            EcMath.scalarMultiply(curve, a.c1Ref(), scalar, c1, draft);
            EcMath.scalarMultiply(curve, a.c2Ref(), scalar, c2, draft);
            return rerandomize(publicKey, c1, c2, random);
        } finally {
            c1.clear();
            c2.clear();
            draft.clear();
        }
    }

    public static Sm2ElGamalCiphertext multiply(
            Sm2PublicKey publicKey,
            Sm2ElGamalCiphertext a,
            long scalar) {
        return multiply(publicKey, a, uint32(scalar));
    }

    private static Sm2ElGamalCiphertext rerandomize(
            Sm2PublicKey publicKey,
            EcPoint c1,
            EcPoint c2,
            SecureRandom random) {
        EcCurve curve = publicKey.curve();
        EcDraft draft = new EcDraft();
        Uint256 k = Uint256.zero();
        EcPoint kG = EcPoint.infinity();
        EcPoint kP = EcPoint.infinity();
        EcPoint r1 = EcPoint.infinity();
        EcPoint r2 = EcPoint.infinity();

        try {
            LIRandom.nonZeroOrderElement(curve.order(), k, random);
            Sm2Precompute.generatorMultiply(curve, k, kG, draft);
            EcMath.scalarMultiply(curve, publicKey.pointRef(), k, kP, draft);
            EcMath.add(curve, c1, kG, r1, draft);
            EcMath.add(curve, c2, kP, r2, draft);
            EcMath.toAffine(curve, r1, draft);
            EcMath.toAffine(curve, r2, draft);
            return new Sm2ElGamalCiphertext(curve, r1, r2);
        } finally {
            k.clear();
            kG.clear();
            kP.clear();
            r1.clear();
            r2.clear();
            draft.clear();
        }
    }

    private static EcPoint pointAdd(EcCurve curve, EcPoint a, EcPoint b) {
        EcDraft draft = new EcDraft();
        EcPoint out = EcPoint.infinity();
        try {
            EcMath.add(curve, a, b, out, draft);
            EcMath.toAffine(curve, out, draft);
            return out.copy();
        } finally {
            out.clear();
            draft.clear();
        }
    }

    private static EcPoint pointSubtract(EcCurve curve, EcPoint a, EcPoint b) {
        EcDraft draft = new EcDraft();
        EcPoint out = EcPoint.infinity();
        try {
            subtract(curve, a, b, out, draft);
            EcMath.toAffine(curve, out, draft);
            return out.copy();
        } finally {
            out.clear();
            draft.clear();
        }
    }

    private static EcPoint pointNegate(EcCurve curve, EcPoint p) {
        EcDraft draft = new EcDraft();
        EcPoint out = EcPoint.infinity();
        try {
            negate(curve, p, out, draft);
            EcMath.toAffine(curve, out, draft);
            return out.copy();
        } finally {
            out.clear();
            draft.clear();
        }
    }

    private static void subtract(EcCurve curve, EcPoint a, EcPoint b, EcPoint out, EcDraft draft) {
        EcPoint neg = EcPoint.infinity();
        try {
            negate(curve, b, neg, draft);
            EcMath.add(curve, a, neg, out, draft);
        } finally {
            neg.clear();
        }
    }

    private static void negate(EcCurve curve, EcPoint p, EcPoint out, EcDraft draft) {
        if (p.isInfinity()) {
            out.setInfinity();
            return;
        }
        EcPoint affine = p.copy();
        EcMath.toAffine(curve, affine, draft);
        Uint256 y = Uint256.zero();
        try {
            Sm2PrimeMod.negate(affine.y(), y);
            out.setAffine(affine.x(), y);
        } finally {
            y.clear();
            affine.clear();
        }
    }

    private static void checkEncryptInput(Sm2PublicKey publicKey, long value, SecureRandom random) {
        if (publicKey == null || random == null || value < 0 || value > UINT32_MAX) {
            throw new GmSSLException("Invalid SM2 ElGamal encrypt input");
        }
    }

    private static void checkHomInput(
            Sm2PublicKey publicKey,
            Sm2ElGamalCiphertext a,
            Sm2ElGamalCiphertext b,
            SecureRandom random) {
        checkHomInput(publicKey, a, random);
        if (b == null || b.curve() != publicKey.curve()) {
            throw new GmSSLException("Invalid SM2 ElGamal ciphertext");
        }
    }

    private static void checkHomInput(
            Sm2PublicKey publicKey,
            Sm2ElGamalCiphertext a,
            SecureRandom random) {
        if (publicKey == null || a == null || random == null || a.curve() != publicKey.curve()) {
            throw new GmSSLException("Invalid SM2 ElGamal input");
        }
    }

    private static Uint256 uint32(long value) {
        if (value < 0 || value > UINT32_MAX) {
            throw new GmSSLException("SM2 ElGamal uint32 value out of range");
        }
        return Uint256.of(value, 0, 0, 0);
    }

    private static String xKey(EcPoint point) {
        return point.x().toHex();
    }

    private static final class DecryptTable {
        private static final class Holder {
            private static final DecryptTable INSTANCE = new DecryptTable();
        }

        private final Map<String, Integer> offsets;
        private final EcPoint giantStep;

        private DecryptTable() {
            EcCurve curve = org.yuaniho.sm2.curve.Sm2Curve.curve();
            EcDraft draft = new EcDraft();
            Map<String, Integer> map = new HashMap<>(BABY_STEP_SIZE * 2);
            EcPoint p = EcPoint.infinity();
            EcPoint g = curve.generator();
            EcPoint giant = EcPoint.infinity();

            try {
                for (int i = 0; i < BABY_STEP_SIZE; i++) {
                    EcMath.add(curve, p, g, p, draft);
                    EcMath.toAffine(curve, p, draft);
                    map.putIfAbsent(xKey(p), i);
                }
                Sm2Precompute.generatorMultiply(curve, Uint256.of(BABY_STEP_SIZE, 0, 0, 0), giant, draft);
                negate(curve, giant, giant, draft);
                EcMath.toAffine(curve, giant, draft);
                this.offsets = map;
                this.giantStep = giant.copy();
            } finally {
                p.clear();
                g.clear();
                giant.clear();
                draft.clear();
            }
        }

        static DecryptTable get() {
            return Holder.INSTANCE;
        }

        long solve(EcCurve curve, EcPoint point, EcDraft draft) {
            EcPoint p = point.copy();
            try {
                for (int i = 0; i < BABY_STEP_SIZE; i++) {
                    if (p.isInfinity()) {
                        return ((long) i) << 16;
                    }
                    EcMath.toAffine(curve, p, draft);
                    Integer offset = offsets.get(xKey(p));
                    if (offset != null) {
                        return (((long) i) << 16) + offset + 1L;
                    }
                    EcMath.add(curve, p, giantStep, p, draft);
                }
                throw new GmSSLException("SM2 ElGamal plaintext is out of uint32 range");
            } finally {
                p.clear();
            }
        }
    }
}
