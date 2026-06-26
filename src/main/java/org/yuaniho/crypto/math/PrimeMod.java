package org.yuaniho.crypto.math;

import org.yuaniho.core.GmSSLException;

public final class PrimeMod {
    private final PrimeModOps ops;

    public PrimeMod(Uint256 modulus) {
        this(new GenericPrimeModOps(modulus));
    }

    public PrimeMod(PrimeModOps ops) {
        if (ops == null) {
            throw new GmSSLException("Invalid prime mod ops");
        }
        this.ops = ops;
    }

    public static PrimeMod of(Uint256 modulus) {
        return new PrimeMod(modulus);
    }

    public static PrimeMod of(PrimeModOps ops) {
        return new PrimeMod(ops);
    }

    public Uint256 modulus() {
        return ops.modulus();
    }

    public Uint256 normalize(Uint256 value) {
        return ops.normalize(value);
    }

    public Uint256 normalize(Uint256 value, ModDraft draft) {
        return ops.normalize(value, draft);
    }

    public Uint256 normalize(Uint256 value, Uint256 out, ModDraft draft) {
        return ops.normalize(value, out, draft);
    }

    public Uint256 add(Uint256 left, Uint256 right) {
        return ops.add(left, right);
    }

    public Uint256 add(Uint256 left, Uint256 right, ModDraft draft) {
        return ops.add(left, right, draft);
    }

    public Uint256 add(Uint256 left, Uint256 right, Uint256 out, ModDraft draft) {
        return ops.add(left, right, out, draft);
    }

    public Uint256 subtract(Uint256 left, Uint256 right) {
        return ops.subtract(left, right);
    }

    public Uint256 subtract(Uint256 left, Uint256 right, ModDraft draft) {
        return ops.subtract(left, right, draft);
    }

    public Uint256 subtract(Uint256 left, Uint256 right, Uint256 out, ModDraft draft) {
        return ops.subtract(left, right, out, draft);
    }

    public Uint256 negate(Uint256 value) {
        return ops.negate(value);
    }

    public Uint256 negate(Uint256 value, ModDraft draft) {
        return ops.negate(value, draft);
    }

    public Uint256 negate(Uint256 value, Uint256 out, ModDraft draft) {
        return ops.negate(value, out, draft);
    }

    public Uint256 multiply(Uint256 left, Uint256 right) {
        return ops.multiply(left, right);
    }

    public Uint256 multiply(Uint256 left, Uint256 right, Uint256 out, ModDraft draft) {
        return ops.multiply(left, right, out, draft);
    }

    public Uint256 square(Uint256 value) {
        return ops.square(value);
    }

    public Uint256 square(Uint256 value, Uint256 out, ModDraft draft) {
        return ops.square(value, out, draft);
    }

    public Uint256 inverse(Uint256 value) {
        return ops.inverse(value);
    }

    public Uint256 inverse(Uint256 value, Uint256 out, ModDraft draft) {
        return ops.inverse(value, out, draft);
    }

    public Uint256 inverseEuclid(Uint256 value) {
        return ops.inverseEuclid(value);
    }

    public Uint256 inverseEuclid(Uint256 value, Uint256 out, ModDraft draft) {
        return ops.inverseEuclid(value, out, draft);
    }

    public Uint256 inverseBinaryGcd(Uint256 value) {
        return ops.inverseBinaryGcd(value);
    }

    public Uint256 inverseBinaryGcd(Uint256 value, Uint256 out, ModDraft draft) {
        return ops.inverseBinaryGcd(value, out, draft);
    }

    public Uint256 conditionalSubtractMod(Uint256 value, Uint256 out, ModDraft draft) {
        return ops.conditionalSubtractMod(value, out, draft);
    }

    public Uint256 conditionalAddMod(Uint256 value, int mask, Uint256 out, ModDraft draft) {
        return ops.conditionalAddMod(value, mask, out, draft);
    }

    public Uint256 pow(Uint256 value, Uint256 exponent) {
        return ops.pow(value, exponent);
    }

    public Uint256 pow(Uint256 value, Uint256 exponent, Uint256 out, ModDraft draft) {
        return ops.pow(value, exponent, out, draft);
    }

    public void batchInverse(Uint256[] values, Uint256[] out, ModDraft draft) {
        ops.batchInverse(values, out, draft);
    }

    public void batchInverse(Uint256[] values, int offset, int length, Uint256[] out, int outOffset, ModDraft draft) {
        ops.batchInverse(values, offset, length, out, outOffset, draft);
    }

    public Uint256 reduce(Uint512 value) {
        return ops.reduce(value);
    }

    public Uint256 reduce(Uint512 value, Uint256 out, ModDraft draft) {
        return ops.reduce(value, out, draft);
    }

    public boolean modSqrt(Uint256 x, Uint256 y, ModDraft draft) {
        return ops.modSqrt(x, y, draft);
    }
}
