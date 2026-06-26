package org.yuaniho.crypto.math;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.SecureRandoms;

import java.security.SecureRandom;
import java.util.Arrays;

public final class LIRandom {
    private LIRandom() {}

    public static Uint256 uint256() {
        return uint256(SecureRandoms.getDefault());
    }

    public static Uint256 uint256(SecureRandom random) {
        return uint256(Uint256.zero(), random);
    }

    public static Uint256 uint256(Uint256 out) {
        return uint256(out, SecureRandoms.getDefault());
    }

    public static Uint256 uint256(Uint256 out, SecureRandom random) {
        checkOut(out);
        checkRandom(random);

        byte[] buffer = new byte[Uint256.BYTE_SIZE];
        random.nextBytes(buffer);
        out.setBytes(buffer);
        Bytes.clear(buffer);
        return out;
    }

    public static void fillUint256(Uint256 out) {
        fillUint256(out, SecureRandoms.getDefault());
    }

    public static void fillUint256(Uint256 out, SecureRandom random) {
        uint256(out, random);
    }

    public static Uint512 uint512() {
        return uint512(SecureRandoms.getDefault());
    }

    public static Uint512 uint512(SecureRandom random) {
        return uint512(Uint512.zero(), random);
    }

    public static Uint512 uint512(Uint512 out) {
        return uint512(out, SecureRandoms.getDefault());
    }

    public static Uint512 uint512(Uint512 out, SecureRandom random) {
        checkOut(out);
        checkRandom(random);

        byte[] buffer = new byte[Uint512.BYTE_SIZE];
        random.nextBytes(buffer);
        out.setBytes(buffer);
        Bytes.clear(buffer);
        return out;
    }

    public static void fillUint512(Uint512 out) {
        fillUint512(out, SecureRandoms.getDefault());
    }

    public static void fillUint512(Uint512 out, SecureRandom random) {
        uint512(out, random);
    }

    public static Uint256 uint256Between(Uint256 minInclusive, Uint256 maxExclusive) {
        return uint256Between(minInclusive, maxExclusive, SecureRandoms.getDefault());
    }

    public static Uint256 uint256Between(Uint256 minInclusive, Uint256 maxExclusive, SecureRandom random) {
        return uint256Between(minInclusive, maxExclusive, Uint256.zero(), random);
    }

    public static Uint256 uint256Between(Uint256 minInclusive, Uint256 maxExclusive, Uint256 out) {
        return uint256Between(minInclusive, maxExclusive, out, SecureRandoms.getDefault());
    }

    public static Uint256 uint256Between(Uint256 minInclusive, Uint256 maxExclusive, Uint256 out, SecureRandom random) {
        checkOut(out);
        checkRandom(random);
        if (minInclusive == null || maxExclusive == null || minInclusive.compareTo(maxExclusive) >= 0) {
            throw new GmSSLException("Invalid random range");
        }

        Uint256 range = maxExclusive.copy().subtract(minInclusive);
        uint256LessThan(range, out, random);
        out.add(minInclusive);
        return out.clearOverflow();
    }

    public static Uint256 uint256LessThan(Uint256 upperExclusive) {
        return uint256LessThan(upperExclusive, SecureRandoms.getDefault());
    }

    public static Uint256 uint256LessThan(Uint256 upperExclusive, SecureRandom random) {
        return uint256LessThan(upperExclusive, Uint256.zero(), random);
    }

    public static Uint256 uint256LessThan(Uint256 upperExclusive, Uint256 out) {
        return uint256LessThan(upperExclusive, out, SecureRandoms.getDefault());
    }

    public static Uint256 uint256LessThan(Uint256 upperExclusive, Uint256 out, SecureRandom random) {
        checkUpper(upperExclusive);
        checkOut(out);
        checkRandom(random);

        int bits = upperExclusive.bitLength();
        int bytes = (bits + 7) >>> 3;
        int excessBits = (bytes << 3) - bits;
        byte[] sample = new byte[bytes];
        byte[] fixed = new byte[Uint256.BYTE_SIZE];

        do {
            random.nextBytes(sample);
            sample[0] &= (byte) (0xff >>> excessBits);
            Arrays.fill(fixed, (byte) 0);
            System.arraycopy(sample, 0, fixed, Uint256.BYTE_SIZE - bytes, bytes);
            out.setBytes(fixed);
        } while (out.compareTo(upperExclusive) >= 0);

        Bytes.clear(sample);
        Bytes.clear(fixed);
        return out;
    }

    public static Uint256 nonZeroUint256LessThan(Uint256 upperExclusive) {
        return nonZeroUint256LessThan(upperExclusive, SecureRandoms.getDefault());
    }

    public static Uint256 nonZeroUint256LessThan(Uint256 upperExclusive, SecureRandom random) {
        return nonZeroUint256LessThan(upperExclusive, Uint256.zero(), random);
    }

    public static Uint256 nonZeroUint256LessThan(Uint256 upperExclusive, Uint256 out) {
        return nonZeroUint256LessThan(upperExclusive, out, SecureRandoms.getDefault());
    }

    public static Uint256 nonZeroUint256LessThan(Uint256 upperExclusive, Uint256 out, SecureRandom random) {
        checkUpper(upperExclusive);
        if (upperExclusive.compareTo(1, 0, 0, 0) <= 0) {
            throw new GmSSLException("Invalid random upper bound");
        }

        do {
            uint256LessThan(upperExclusive, out, random);
        } while (out.isZero());
        return out;
    }

    public static Uint256 modElement(PrimeMod mod) {
        return modElement(mod, SecureRandoms.getDefault());
    }

    public static Uint256 modElement(PrimeMod mod, SecureRandom random) {
        return modElement(mod, Uint256.zero(), random);
    }

    public static Uint256 modElement(PrimeMod mod, Uint256 out) {
        return modElement(mod, out, SecureRandoms.getDefault());
    }

    public static Uint256 modElement(PrimeMod mod, Uint256 out, SecureRandom random) {
        checkMod(mod);
        return uint256LessThan(mod.modulus(), out, random);
    }

    public static Uint256 nonZeroModElement(PrimeMod mod) {
        return nonZeroModElement(mod, SecureRandoms.getDefault());
    }

    public static Uint256 nonZeroModElement(PrimeMod mod, SecureRandom random) {
        return nonZeroModElement(mod, Uint256.zero(), random);
    }

    public static Uint256 nonZeroModElement(PrimeMod mod, Uint256 out) {
        return nonZeroModElement(mod, out, SecureRandoms.getDefault());
    }

    public static Uint256 nonZeroModElement(PrimeMod mod, Uint256 out, SecureRandom random) {
        checkMod(mod);
        return nonZeroUint256LessThan(mod.modulus(), out, random);
    }

    public static Uint256 orderElement(OrderMod mod) {
        return orderElement(mod, SecureRandoms.getDefault());
    }

    public static Uint256 orderElement(OrderMod mod, SecureRandom random) {
        return orderElement(mod, Uint256.zero(), random);
    }

    public static Uint256 orderElement(OrderMod mod, Uint256 out) {
        return orderElement(mod, out, SecureRandoms.getDefault());
    }

    public static Uint256 orderElement(OrderMod mod, Uint256 out, SecureRandom random) {
        checkOrder(mod);
        return uint256LessThan(mod.order(), out, random);
    }

    public static Uint256 nonZeroOrderElement(OrderMod mod) {
        return nonZeroOrderElement(mod, SecureRandoms.getDefault());
    }

    public static Uint256 nonZeroOrderElement(OrderMod mod, SecureRandom random) {
        return nonZeroOrderElement(mod, Uint256.zero(), random);
    }

    public static Uint256 nonZeroOrderElement(OrderMod mod, Uint256 out) {
        return nonZeroOrderElement(mod, out, SecureRandoms.getDefault());
    }

    public static Uint256 nonZeroOrderElement(OrderMod mod, Uint256 out, SecureRandom random) {
        checkOrder(mod);
        return nonZeroUint256LessThan(mod.order(), out, random);
    }

    public static Uint256 fieldElement(FieldMod field) {
        return fieldElement(field, SecureRandoms.getDefault());
    }

    public static Uint256 fieldElement(FieldMod field, SecureRandom random) {
        return fieldElement(field, Uint256.zero(), random);
    }

    public static Uint256 fieldElement(FieldMod field, Uint256 out) {
        return fieldElement(field, out, SecureRandoms.getDefault());
    }

    public static Uint256 fieldElement(FieldMod field, Uint256 out, SecureRandom random) {
        checkField(field);
        return uint256LessThan(field.modulus(), out, random);
    }

    public static Uint256 nonZeroFieldElement(FieldMod field) {
        return nonZeroFieldElement(field, SecureRandoms.getDefault());
    }

    public static Uint256 nonZeroFieldElement(FieldMod field, SecureRandom random) {
        return nonZeroFieldElement(field, Uint256.zero(), random);
    }

    public static Uint256 nonZeroFieldElement(FieldMod field, Uint256 out) {
        return nonZeroFieldElement(field, out, SecureRandoms.getDefault());
    }

    public static Uint256 nonZeroFieldElement(FieldMod field, Uint256 out, SecureRandom random) {
        checkField(field);
        return nonZeroUint256LessThan(field.modulus(), out, random);
    }

    public static Uint256 scalar(ScalarMod scalar) {
        return scalar(scalar, SecureRandoms.getDefault());
    }

    public static Uint256 scalar(ScalarMod scalar, SecureRandom random) {
        return scalar(scalar, Uint256.zero(), random);
    }

    public static Uint256 scalar(ScalarMod scalar, Uint256 out) {
        return scalar(scalar, out, SecureRandoms.getDefault());
    }

    public static Uint256 scalar(ScalarMod scalar, Uint256 out, SecureRandom random) {
        checkScalar(scalar);
        return uint256LessThan(scalar.order(), out, random);
    }

    public static Uint256 nonZeroScalar(ScalarMod scalar) {
        return nonZeroScalar(scalar, SecureRandoms.getDefault());
    }

    public static Uint256 nonZeroScalar(ScalarMod scalar, SecureRandom random) {
        return nonZeroScalar(scalar, Uint256.zero(), random);
    }

    public static Uint256 nonZeroScalar(ScalarMod scalar, Uint256 out) {
        return nonZeroScalar(scalar, out, SecureRandoms.getDefault());
    }

    public static Uint256 nonZeroScalar(ScalarMod scalar, Uint256 out, SecureRandom random) {
        checkScalar(scalar);
        return nonZeroUint256LessThan(scalar.order(), out, random);
    }

    private static void checkRandom(SecureRandom random) {
        if (random == null) {
            throw new GmSSLException("Null secure random");
        }
    }

    private static void checkUpper(Uint256 upperExclusive) {
        if (upperExclusive == null || upperExclusive.isZero()) {
            throw new GmSSLException("Invalid random upper bound");
        }
    }

    private static void checkMod(PrimeMod mod) {
        if (mod == null) {
            throw new GmSSLException("Null prime mod");
        }
    }

    private static void checkOrder(OrderMod mod) {
        if (mod == null) {
            throw new GmSSLException("Null order mod");
        }
    }

    private static void checkField(FieldMod field) {
        if (field == null) {
            throw new GmSSLException("Null field mod");
        }
    }

    private static void checkScalar(ScalarMod scalar) {
        if (scalar == null) {
            throw new GmSSLException("Null scalar mod");
        }
    }

    private static void checkOut(Uint256 out) {
        if (out == null) {
            throw new GmSSLException("Null uint256 output");
        }
    }

    private static void checkOut(Uint512 out) {
        if (out == null) {
            throw new GmSSLException("Null uint512 output");
        }
    }
}
