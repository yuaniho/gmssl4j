package org.yuaniho.sm2.curve;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.math.ModDraft;
import org.yuaniho.crypto.math.PrimeMod;
import org.yuaniho.crypto.math.PrimeModOps;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.crypto.math.Uint256Core;

public final class Sm2PrimeMod implements PrimeModOps {
    private static final long M32 = 0xffffffffL;

    private static final Uint256 P = Uint256.fromHex(
            "fffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff");

    /** Uint256 little-endian 64-bit limbs of P. */
    private static final long P0 = 0xffffffffffffffffL;
    private static final long P1 = 0xffffffff00000000L;
    private static final long P2 = 0xffffffffffffffffL;
    private static final long P3 = 0xfffffffeffffffffL;

    private static final PrimeMod GENERIC = PrimeMod.of(P);

    private static final ThreadLocal<Sm2PrimeModDraft> SCRATCH =
            ThreadLocal.withInitial(Sm2PrimeModDraft::new);

    public Sm2PrimeMod() {}

    /**
     * Normalize a 256-bit value into [0, p). The input should not carry a
     * meaningful overflow bit; products must be reduced with {@link #reduce(long[], Uint256)}.
     */
    public static Uint256 normalize(Uint256 value, Uint256 out) {
        check(value);
        check(out);
        return normalizeUnchecked(value, out);
    }

    private static Uint256 normalizeUnchecked(Uint256 value, Uint256 out) {
        out.set(value).clearOverflow();
        if (gteP(out)) {
            subP(out);
        }
        return out.clearOverflow();
    }

    /** out = (x + y) mod p. Inputs are expected to be canonical field elements. */
    public static Uint256 add(Uint256 x, Uint256 y, Uint256 out) {
        check(x);
        check(y);
        check(out);
        return addUnchecked(x, y, out);
    }

    private static Uint256 addUnchecked(Uint256 x, Uint256 y, Uint256 out) {
        long c = Uint256Core.add(out,
                x.limb(0), x.limb(1), x.limb(2), x.limb(3),
                y.limb(0), y.limb(1), y.limb(2), y.limb(3));

        if (c != 0 || gteP(out)) {
            subP(out);
        }

        return out.clearOverflow();
    }

    /** out = (x - y) mod p. Inputs are expected to be canonical field elements. */
    public static Uint256 subtract(Uint256 x, Uint256 y, Uint256 out) {
        check(x);
        check(y);
        check(out);
        return subtractUnchecked(x, y, out);
    }

    private static Uint256 subtractUnchecked(Uint256 x, Uint256 y, Uint256 out) {
        long b = Uint256Core.sub(out,
                x.limb(0), x.limb(1), x.limb(2), x.limb(3),
                y.limb(0), y.limb(1), y.limb(2), y.limb(3));

        if (b != 0) {
            addP(out);
        }

        return out.clearOverflow();
    }

    /** out = -x mod p. */
    public static Uint256 negate(Uint256 x, Uint256 out) {
        check(x);
        check(out);
        return negateUnchecked(x, out);
    }

    private static Uint256 negateUnchecked(Uint256 x, Uint256 out) {
        if (x.isZero()) {
            return out.clear();
        }

        Uint256Core.sub(out,
                P0, P1, P2, P3,
                x.limb(0), x.limb(1), x.limb(2), x.limb(3));
        return out.clearOverflow();
    }

    /** out = 2 * x mod p. Inputs are expected to be canonical field elements. */
    public static Uint256 twice(Uint256 x, Uint256 out) {
        check(x);
        check(out);
        return twiceUnchecked(x, out);
    }

    private static Uint256 twiceUnchecked(Uint256 x, Uint256 out) {
        long c = Uint256Core.add(out,
                x.limb(0), x.limb(1), x.limb(2), x.limb(3),
                x.limb(0), x.limb(1), x.limb(2), x.limb(3));

        if (c != 0 || gteP(out)) {
            subP(out);
        }

        return out.clearOverflow();
    }

    /** out = x * y mod p. Inputs are expected to be canonical field elements. */
    public static Uint256 multiply(Uint256 x, Uint256 y, Uint256 out) {
        check(x);
        check(y);
        check(out);
        return multiplyUnchecked(x, y, out);
    }

    private static Uint256 multiplyUnchecked(Uint256 x, Uint256 y, Uint256 out) {
        Sm2PrimeModDraft scratch = SCRATCH.get();
        long[] zz = scratch.ext;

        multiplyToExt(x, y, zz);
        return reduceUnchecked(zz, out);
    }

    /** out = x^2 mod p. Inputs are expected to be canonical field elements. */
    public static Uint256 square(Uint256 x, Uint256 out) {
        check(x);
        check(out);
        return squareUnchecked(x, out);
    }

    private static Uint256 squareUnchecked(Uint256 x, Uint256 out) {
        Sm2PrimeModDraft scratch = SCRATCH.get();
        long[] zz = scratch.ext;

        multiplyToExt(x, x, zz);
        return reduceUnchecked(zz, out);
    }

    @Override
    public Uint256 modulus() {
        return P.copy();
    }

    @Override
    public Uint256 normalize(Uint256 x) {
        return normalize(x, x);
    }

    @Override
    public Uint256 normalize(Uint256 x, ModDraft draft) {
        checkDraft(draft);
        return normalize(x, x);
    }

    @Override
    public Uint256 normalize(Uint256 x, Uint256 out, ModDraft draft) {
        checkDraft(draft);
        return normalize(x, out);
    }

    @Override
    public Uint256 add(Uint256 x, Uint256 y) {
        return addCanonicalized(x, y, x);
    }

    @Override
    public Uint256 add(Uint256 x, Uint256 y, ModDraft draft) {
        checkDraft(draft);
        return addCanonicalized(x, y, x);
    }

    @Override
    public Uint256 add(Uint256 x, Uint256 y, Uint256 out, ModDraft draft) {
        checkDraft(draft);
        return addCanonicalized(x, y, out);
    }

    @Override
    public Uint256 subtract(Uint256 x, Uint256 y) {
        return subtractCanonicalized(x, y, x);
    }

    @Override
    public Uint256 subtract(Uint256 x, Uint256 y, ModDraft draft) {
        checkDraft(draft);
        return subtractCanonicalized(x, y, x);
    }

    @Override
    public Uint256 subtract(Uint256 x, Uint256 y, Uint256 out, ModDraft draft) {
        checkDraft(draft);
        return subtractCanonicalized(x, y, out);
    }

    @Override
    public Uint256 negate(Uint256 x) {
        return negateCanonicalized(x, x);
    }

    @Override
    public Uint256 negate(Uint256 x, ModDraft draft) {
        checkDraft(draft);
        return negateCanonicalized(x, x);
    }

    @Override
    public Uint256 negate(Uint256 x, Uint256 out, ModDraft draft) {
        checkDraft(draft);
        return negateCanonicalized(x, out);
    }

    @Override
    public Uint256 multiply(Uint256 x, Uint256 y) {
        return multiplyCanonicalized(x, y, x);
    }

    @Override
    public Uint256 multiply(Uint256 x, Uint256 y, Uint256 out, ModDraft draft) {
        checkDraft(draft);
        return multiplyCanonicalized(x, y, out);
    }

    @Override
    public Uint256 square(Uint256 x) {
        return squareCanonicalized(x, x);
    }

    @Override
    public Uint256 square(Uint256 x, Uint256 out, ModDraft draft) {
        checkDraft(draft);
        return squareCanonicalized(x, out);
    }

    @Override
    public Uint256 inverse(Uint256 x) {
        return inverse(x, Uint256.zero(), new ModDraft());
    }

    @Override
    public Uint256 inverse(Uint256 x, Uint256 out, ModDraft draft) {
        check(x);
        check(out);
        checkDraft(draft);
        return inverseUnchecked(x, out);
    }

    @Override
    public Uint256 inverseEuclid(Uint256 x) {
        return GENERIC.inverseEuclid(x);
    }

    @Override
    public Uint256 inverseEuclid(Uint256 x, Uint256 out, ModDraft draft) {
        return GENERIC.inverseEuclid(x, out, draft);
    }

    @Override
    public Uint256 inverseBinaryGcd(Uint256 x) {
        return GENERIC.inverseBinaryGcd(x);
    }

    @Override
    public Uint256 inverseBinaryGcd(Uint256 x, Uint256 out, ModDraft draft) {
        return GENERIC.inverseBinaryGcd(x, out, draft);
    }

    @Override
    public Uint256 conditionalSubtractMod(Uint256 x, Uint256 out, ModDraft draft) {
        return GENERIC.conditionalSubtractMod(x, out, draft);
    }

    @Override
    public Uint256 conditionalAddMod(Uint256 x, int mask, Uint256 out, ModDraft draft) {
        return GENERIC.conditionalAddMod(x, mask, out, draft);
    }

    @Override
    public Uint256 pow(Uint256 x, Uint256 exponent) {
        return GENERIC.pow(x, exponent);
    }

    @Override
    public Uint256 pow(Uint256 x, Uint256 exponent, Uint256 out, ModDraft draft) {
        return GENERIC.pow(x, exponent, out, draft);
    }

    @Override
    public void batchInverse(Uint256[] values, Uint256[] out, ModDraft draft) {
        if (values == null) {
            throw new GmSSLException("Null uint256 values");
        }
        batchInverse(values, 0, values.length, out, 0, draft);
    }

    @Override
    public void batchInverse(Uint256[] values, int offset, int length, Uint256[] out, int outOffset, ModDraft draft) {
        checkDraft(draft);
        checkArrayRange(values, offset, length, "Invalid uint256 values range");
        checkArrayRange(out, outOffset, length, "Invalid uint256 output range");
        if (rangesOverlap(values, offset, out, outOffset, length)) {
            throw new GmSSLException("Batch inverse input and output ranges must not overlap");
        }
        if (length == 0) {
            return;
        }

        for (int i = 0; i < length; i++) {
            Uint256 value = values[offset + i];
            check(value);
            Uint256 prefix = out[outOffset + i];
            if (prefix == null) {
                prefix = Uint256.zero();
                out[outOffset + i] = prefix;
            }
            normalizeUnchecked(value, prefix);
            if (prefix.isZero()) {
                throw new GmSSLException("Zero has no modular inverse");
            }
            if (i > 0) {
                multiplyUnchecked(out[outOffset + i - 1], prefix, prefix);
            }
        }

        Sm2PrimeModDraft scratch = SCRATCH.get();
        Uint256 inv = inverseUnchecked(out[outOffset + length - 1], scratch.a);
        Uint256 temp = scratch.b;
        Uint256 value = scratch.d;

        for (int i = length - 1; i > 0; i--) {
            multiplyUnchecked(inv, out[outOffset + i - 1], temp);
            out[outOffset + i].set(temp);

            normalizeUnchecked(values[offset + i], value);
            multiplyUnchecked(inv, value, inv);
        }

        out[outOffset].set(inv);
    }

    @Override
    public Uint256 reduce(org.yuaniho.crypto.math.Uint512 x) {
        return GENERIC.reduce(x);
    }

    @Override
    public Uint256 reduce(org.yuaniho.crypto.math.Uint512 x, Uint256 out, ModDraft draft) {
        return GENERIC.reduce(x, out, draft);
    }

    @Override
    public boolean modSqrt(Uint256 x, Uint256 y, ModDraft draft) {
        check(x);
        check(y);
        checkDraft(draft);

        Sm2PrimeModDraft scratch = SCRATCH.get();

        Uint256 a = normalizeUnchecked(x, scratch.a);

        if (a.isZero()) {
            y.clear();
            return true;
        }

        modSqrtUnchecked(a, y);

        return verifySqrtUnchecked(a, y);
    }

    /**
     * Reduce a 512-bit value stored as 16 little-endian 32-bit words.
     * Each word must be in [0, 2^32).
     *
     * <p>This method does not mutate {@code xx}.</p>
     */
    public static Uint256 reduce(long[] xx, Uint256 out) {
        check(out);

        if (xx == null || xx.length != 16) {
            throw new GmSSLException("Invalid SM2 field extended value");
        }

        return reduceUnchecked(xx, out);
    }

    private static Uint256 modSqrtUnchecked(Uint256 x, Uint256 out) {
        /*
         * SM2 prime:
         *
         * p = 2^256 - 2^224 - 2^96 + 2^64 - 1
         *
         * Since p % 4 == 3:
         *
         * sqrt(x) = x^((p + 1) / 4) mod p
         *
         * And:
         *
         * (p + 1) / 4
         * = 2^254 - 2^222 - 2^94 + 2^62
         * = 2^62 * (2^32 - 1) * (2^160 - 1)
         */

        Sm2PrimeModDraft scratch = SCRATCH.get();

        Uint256 r = scratch.b;
        Uint256 saved = scratch.c;
        Uint256 t32 = scratch.d;

        r.set(x);

        /*
         * r = x^(2^32 - 1)
         *
         * Build:
         *
         * x^(2^2  - 1)
         * x^(2^4  - 1)
         * x^(2^8  - 1)
         * x^(2^16 - 1)
         * x^(2^32 - 1)
         */

        // r = x^3 = x^(2^2 - 1)
        squareUnchecked(r, r);
        multiplyUnchecked(r, x, r);

        // r = x^(2^4 - 1)
        squarePowMulSelf(r, 2, saved);

        // r = x^(2^8 - 1)
        squarePowMulSelf(r, 4, saved);

        // r = x^(2^16 - 1)
        squarePowMulSelf(r, 8, saved);

        // r = x^(2^32 - 1)
        squarePowMulSelf(r, 16, saved);

        t32.set(r);

        squarePowMulSelf(r, 32, saved);

        squarePowMulSelf(r, 64, saved);
        squareN(r, 32, r);
        multiplyUnchecked(r, t32, r);

        squarePowMulSelf(r, 1, saved);

        squarePowMulSelf(r, 2, saved);

        squarePowMulSelf(r, 4, saved);

        squarePowMulSelf(r, 8, saved);

        squarePowMulSelf(r, 16, saved);

        squareN(r, 62, r);

        return out.set(r).clearOverflow();
    }

    private static Uint256 squarePowMulSelf(Uint256 x, int count, Uint256 saved) {
        /*
         * saved = old x
         * x = x^(2^count) * saved
         */
        saved.set(x);

        for (int i = 0; i < count; i++) {
            squareUnchecked(x, x);
        }

        return multiplyUnchecked(x, saved, x);
    }

    private static boolean verifySqrtUnchecked(Uint256 x, Uint256 y) {
        Sm2PrimeModDraft scratch = SCRATCH.get();

        Uint256 yy = scratch.e;
        squareUnchecked(y, yy);

        return equalsUint256(yy, x);
    }

    private static boolean equalsUint256(Uint256 x, Uint256 y) {
        return Uint256Core.cmp(
                x.limb(0), x.limb(1), x.limb(2), x.limb(3),
                y.limb(0), y.limb(1), y.limb(2), y.limb(3)) == 0;
    }

    private static Uint256 reduceUnchecked(long[] xx, Uint256 out) {
        long z0 = xx[0];
        long z1 = xx[1];
        long z2 = xx[2];
        long z3 = xx[3];
        long z4 = xx[4];
        long z5 = xx[5];
        long z6 = xx[6];
        long z7 = xx[7];
        long z8 = xx[8];
        long z9 = xx[9];
        long z10 = xx[10];
        long z11 = xx[11];
        long z12 = xx[12];
        long z13 = xx[13];
        long z14 = xx[14];
        long z15 = xx[15];

        /*
         * p = 2^256 - 2^224 - 2^96 + 2^64 - 1
         *
         * Therefore:
         *
         * 2^256 == 2^224 + 2^96 - 2^64 + 1 (mod p)
         *
         * A high 32-bit word at index i folds to:
         *
         * + word[i - 1]
         * + word[i - 5]
         * - word[i - 6]
         * + word[i - 8]
         *
         * The fold is done from high to low so that cascading high-word
         * contributions are preserved without cloning the input array.
         */
        long h;

        h = z15;
        z14 += h;
        z10 += h;
        z9 -= h;
        z7 += h;

        h = z14;
        z13 += h;
        z9 += h;
        z8 -= h;
        z6 += h;

        h = z13;
        z12 += h;
        z8 += h;
        z7 -= h;
        z5 += h;

        h = z12;
        z11 += h;
        z7 += h;
        z6 -= h;
        z4 += h;

        h = z11;
        z10 += h;
        z6 += h;
        z5 -= h;
        z3 += h;

        h = z10;
        z9 += h;
        z5 += h;
        z4 -= h;
        z2 += h;

        h = z9;
        z8 += h;
        z4 += h;
        z3 -= h;
        z1 += h;

        h = z8;
        z7 += h;
        z3 += h;
        z2 -= h;
        z0 += h;

        long carry = 0;
        long v;

        v = z0 + carry;
        long w0 = v & M32;
        carry = v >> 32;

        v = z1 + carry;
        long w1 = v & M32;
        carry = v >> 32;

        v = z2 + carry;
        long w2 = v & M32;
        carry = v >> 32;

        v = z3 + carry;
        long w3 = v & M32;
        carry = v >> 32;

        v = z4 + carry;
        long w4 = v & M32;
        carry = v >> 32;

        v = z5 + carry;
        long w5 = v & M32;
        carry = v >> 32;

        v = z6 + carry;
        long w6 = v & M32;
        carry = v >> 32;

        v = z7 + carry;
        long w7 = v & M32;
        carry = v >> 32;

        /*
         * carry represents carry * 2^256. Fold it with the same SM2 prime
         * relation until it disappears. carry may be negative because the fold
         * uses signed balanced intermediate words.
         */
        while (carry != 0) {
            h = carry;

            w7 += h;
            w3 += h;
            w2 -= h;
            w0 += h;

            carry = 0;

            v = w0 + carry;
            w0 = v & M32;
            carry = v >> 32;

            v = w1 + carry;
            w1 = v & M32;
            carry = v >> 32;

            v = w2 + carry;
            w2 = v & M32;
            carry = v >> 32;

            v = w3 + carry;
            w3 = v & M32;
            carry = v >> 32;

            v = w4 + carry;
            w4 = v & M32;
            carry = v >> 32;

            v = w5 + carry;
            w5 = v & M32;
            carry = v >> 32;

            v = w6 + carry;
            w6 = v & M32;
            carry = v >> 32;

            v = w7 + carry;
            w7 = v & M32;
            carry = v >> 32;
        }

        out.set(
                w0 | (w1 << 32),
                w2 | (w3 << 32),
                w4 | (w5 << 32),
                w6 | (w7 << 32)
        ).clearOverflow();

        while (gteP(out)) {
            subP(out);
        }

        return out.clearOverflow();
    }

    private static void multiplyToExt(Uint256 x, Uint256 y, long[] zz) {
        Uint256Core.mulToExt32(zz, 0,
                x.limb(0), x.limb(1), x.limb(2), x.limb(3),
                y.limb(0), y.limb(1), y.limb(2), y.limb(3));
    }

    private static Uint256 addCanonicalized(Uint256 x, Uint256 y, Uint256 out) {
        check(x);
        check(y);
        check(out);

        Uint256 a = x;
        Uint256 b = y;

        boolean normalizeX = gteP(x);
        boolean normalizeY = gteP(y);

        if (normalizeX || normalizeY) {
            Sm2PrimeModDraft scratch = SCRATCH.get();

            if (normalizeX) {
                a = normalizeUnchecked(x, scratch.a);
            }

            if (normalizeY) {
                b = normalizeUnchecked(y, normalizeX ? scratch.b : scratch.a);
            }
        }

        return addUnchecked(a, b, out);
    }

    private static Uint256 subtractCanonicalized(Uint256 x, Uint256 y, Uint256 out) {
        check(x);
        check(y);
        check(out);

        Uint256 a = x;
        Uint256 b = y;

        boolean normalizeX = gteP(x);
        boolean normalizeY = gteP(y);

        if (normalizeX || normalizeY) {
            Sm2PrimeModDraft scratch = SCRATCH.get();

            if (normalizeX) {
                a = normalizeUnchecked(x, scratch.a);
            }

            if (normalizeY) {
                b = normalizeUnchecked(y, normalizeX ? scratch.b : scratch.a);
            }
        }

        return subtractUnchecked(a, b, out);
    }

    private static Uint256 negateCanonicalized(Uint256 x, Uint256 out) {
        check(x);
        check(out);

        if (gteP(x)) {
            Sm2PrimeModDraft scratch = SCRATCH.get();
            return negateUnchecked(normalizeUnchecked(x, scratch.a), out);
        }

        return negateUnchecked(x, out);
    }

    private static Uint256 multiplyCanonicalized(Uint256 x, Uint256 y, Uint256 out) {
        check(x);
        check(y);
        check(out);

        Uint256 a = x;
        Uint256 b = y;

        boolean normalizeX = gteP(x);
        boolean normalizeY = gteP(y);

        if (normalizeX || normalizeY) {
            Sm2PrimeModDraft scratch = SCRATCH.get();

            if (normalizeX) {
                a = normalizeUnchecked(x, scratch.a);
            }

            if (normalizeY) {
                b = normalizeUnchecked(y, normalizeX ? scratch.b : scratch.a);
            }
        }

        return multiplyUnchecked(a, b, out);
    }

    private static Uint256 squareCanonicalized(Uint256 x, Uint256 out) {
        check(x);
        check(out);

        if (gteP(x)) {
            Sm2PrimeModDraft scratch = SCRATCH.get();
            return squareUnchecked(normalizeUnchecked(x, scratch.a), out);
        }

        return squareUnchecked(x, out);
    }

    private static Uint256 inverseUnchecked(Uint256 x, Uint256 out) {
        Sm2PrimeModDraft scratch = SCRATCH.get();
        Uint256 base = normalizeUnchecked(x, scratch.a);
        if (base.isZero()) {
            throw new GmSSLException("Zero has no modular inverse");
        }

        Uint256 a1 = scratch.b;
        Uint256 a2 = scratch.c;
        Uint256 a3 = scratch.d;
        Uint256 a4 = scratch.e;
        Uint256 a5 = scratch.f;

        squareUnchecked(base, a1);
        multiplyUnchecked(a1, base, a2);
        squareUnchecked(a2, a3);
        squareUnchecked(a3, a3);
        multiplyUnchecked(a3, a2, a3);
        squareUnchecked(a3, a4);
        squareUnchecked(a4, a4);
        squareUnchecked(a4, a4);
        squareUnchecked(a4, a4);
        multiplyUnchecked(a4, a3, a4);

        squareN(a4, 8, a5);
        multiplyUnchecked(a5, a4, a5);
        squareN(a5, 8, a5);
        multiplyUnchecked(a5, a4, a5);
        squareN(a5, 4, a5);
        multiplyUnchecked(a5, a3, a5);
        squareUnchecked(a5, a5);
        squareUnchecked(a5, a5);
        multiplyUnchecked(a5, a2, a5);
        squareUnchecked(a5, a5);
        multiplyUnchecked(a5, base, a5);

        squareUnchecked(a5, a4);
        multiplyUnchecked(a4, a1, a3);
        squareN(a4, 31, a5);
        multiplyUnchecked(a5, a4, a4);
        squareUnchecked(a4, a4);
        multiplyUnchecked(a4, base, a4);
        multiplyUnchecked(a4, a2, a3);

        squareN(a5, 33, a5);
        multiplyUnchecked(a5, a3, a2);
        multiplyUnchecked(a2, a3, a3);
        squareN(a5, 32, a5);
        multiplyUnchecked(a5, a3, a2);
        multiplyUnchecked(a2, a3, a3);
        multiplyUnchecked(a2, a4, a4);
        squareN(a5, 32, a5);
        multiplyUnchecked(a5, a3, a2);
        multiplyUnchecked(a2, a3, a3);
        multiplyUnchecked(a2, a4, a4);
        squareN(a5, 32, a5);
        multiplyUnchecked(a5, a3, a2);
        multiplyUnchecked(a2, a3, a3);
        multiplyUnchecked(a2, a4, a4);
        squareN(a5, 32, a5);
        multiplyUnchecked(a5, a3, a2);
        multiplyUnchecked(a2, a3, a3);
        multiplyUnchecked(a2, a4, a4);
        squareN(a5, 32, a5);

        multiplyUnchecked(a4, a5, out);
        return out.clearOverflow();
    }

    private static Uint256 squareN(Uint256 x, int count, Uint256 out) {
        out.set(x);
        for (int i = 0; i < count; i++) {
            squareUnchecked(out, out);
        }
        return out;
    }

    private static boolean gteP(Uint256 x) {
        return Uint256Core.cmp(x.limb(0), x.limb(1), x.limb(2), x.limb(3), P0, P1, P2, P3) >= 0;
    }

    private static void subP(Uint256 x) {
        Uint256Core.sub(x, x.limb(0), x.limb(1), x.limb(2), x.limb(3), P0, P1, P2, P3);
        x.clearOverflow();
    }

    private static void addP(Uint256 x) {
        Uint256Core.add(x, x.limb(0), x.limb(1), x.limb(2), x.limb(3), P0, P1, P2, P3);
        x.clearOverflow();
    }

    private static void check(Uint256 value) {
        if (value == null) {
            throw new GmSSLException("Null uint256 value");
        }
    }

    private static void checkDraft(ModDraft draft) {
        if (draft == null) {
            throw new GmSSLException("Null mod draft");
        }
    }

    private static void checkArrayRange(Object[] values, int offset, int length, String message) {
        if (values == null || offset < 0 || length < 0 || offset > values.length - length) {
            throw new GmSSLException(message);
        }
    }

    private static boolean rangesOverlap(Object[] left, int leftOffset, Object[] right, int rightOffset, int length) {
        if (left != right || length == 0) {
            return false;
        }
        return leftOffset < rightOffset + length && rightOffset < leftOffset + length;
    }
}
