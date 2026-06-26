package org.yuaniho.crypto.math;

public interface PrimeModOps {
    Uint256 modulus();

    Uint256 normalize(Uint256 x);

    Uint256 normalize(Uint256 x, ModDraft draft);

    Uint256 normalize(Uint256 x, Uint256 out, ModDraft draft);

    Uint256 add(Uint256 x, Uint256 y);

    Uint256 add(Uint256 x, Uint256 y, ModDraft draft);

    Uint256 add(Uint256 x, Uint256 y, Uint256 out, ModDraft draft);

    Uint256 subtract(Uint256 x, Uint256 y);

    Uint256 subtract(Uint256 x, Uint256 y, ModDraft draft);

    Uint256 subtract(Uint256 x, Uint256 y, Uint256 out, ModDraft draft);

    Uint256 negate(Uint256 x);

    Uint256 negate(Uint256 x, ModDraft draft);

    Uint256 negate(Uint256 x, Uint256 out, ModDraft draft);

    Uint256 multiply(Uint256 x, Uint256 y);

    Uint256 multiply(Uint256 x, Uint256 y, Uint256 out, ModDraft draft);

    Uint256 square(Uint256 x);

    Uint256 square(Uint256 x, Uint256 out, ModDraft draft);

    Uint256 inverse(Uint256 x);

    Uint256 inverse(Uint256 x, Uint256 out, ModDraft draft);

    Uint256 inverseEuclid(Uint256 x);

    Uint256 inverseEuclid(Uint256 x, Uint256 out, ModDraft draft);

    Uint256 inverseBinaryGcd(Uint256 x);

    Uint256 inverseBinaryGcd(Uint256 x, Uint256 out, ModDraft draft);

    Uint256 conditionalSubtractMod(Uint256 x, Uint256 out, ModDraft draft);

    Uint256 conditionalAddMod(Uint256 x, int mask, Uint256 out, ModDraft draft);

    Uint256 pow(Uint256 x, Uint256 exponent);

    Uint256 pow(Uint256 x, Uint256 exponent, Uint256 out, ModDraft draft);

    void batchInverse(Uint256[] values, Uint256[] out, ModDraft draft);

    void batchInverse(Uint256[] values, int offset, int length, Uint256[] out, int outOffset, ModDraft draft);

    Uint256 reduce(Uint512 x);

    Uint256 reduce(Uint512 x, Uint256 out, ModDraft draft);

    boolean modSqrt(Uint256 x, Uint256 y, ModDraft draft);
}
