package org.yuaniho.crypto.math;

import org.yuaniho.core.GmSSLException;

import java.math.BigInteger;

public final class GenericPrimeModOps implements PrimeModOps {
    private static final BigInteger MASK_256 = BigInteger.ONE.shiftLeft(Uint256.BIT_SIZE).subtract(BigInteger.ONE);

    private final Uint256 modulus;
    private final long m0;
    private final long m1;
    private final long m2;
    private final long m3;

    public GenericPrimeModOps(Uint256 modulus) {
        checkModulus(modulus);
        this.modulus = modulus.copy().clearOverflow();
        this.m0 = modulus.limb(0);
        this.m1 = modulus.limb(1);
        this.m2 = modulus.limb(2);
        this.m3 = modulus.limb(3);
    }


    public Uint256 modulus() {
        return modulus.copy();
    }

    public Uint256 normalize(Uint256 value) {
        checkValue(value);
        if (value.compareTo(m0, m1, m2, m3) >= 0) {
            value.mod(modulus);
        }
        return value.clearOverflow();
    }

    public Uint256 normalize(Uint256 value, ModDraft draft) {
        checkDraft(draft);
        checkValue(value);
        if (value.compareTo(m0, m1, m2, m3) >= 0) {
            value.mod(modulus, draft.uint);
        }
        return value.clearOverflow();
    }

    public Uint256 normalize(Uint256 value, Uint256 out, ModDraft draft) {
        checkValue(value);
        checkValue(out);
        checkDraft(draft);

        out.set(value);
        return normalize(out, draft);
    }

    public Uint256 add(Uint256 left, Uint256 right) {
        checkValue(left);
        checkValue(right);

        normalize(left);
        Uint256 r = right;
        if (right.compareTo(m0, m1, m2, m3) >= 0) {
            r = right.copy().mod(modulus);
        }
        left.add(r);

        if (left.isOverflow() || left.compareTo(m0, m1, m2, m3) >= 0) {
            left.subtract(modulus);
        }

        return left.clearOverflow();
    }

    public Uint256 add(Uint256 left, Uint256 right, ModDraft draft) {
        checkValue(left);
        checkValue(right);
        checkDraft(draft);

        normalize(left, draft);
        Uint256 r = right;
        if (right.compareTo(m0, m1, m2, m3) >= 0) {
            r = draft.n0.set(right).mod(modulus, draft.uint);
        }
        left.add(r);

        if (left.isOverflow() || left.compareTo(m0, m1, m2, m3) >= 0) {
            left.subtract(modulus);
        }

        return left.clearOverflow();
    }

    public Uint256 add(Uint256 left, Uint256 right, Uint256 out, ModDraft draft) {
        checkValue(left);
        checkValue(right);
        checkValue(out);
        checkDraft(draft);

        Uint256 r = out == right ? draft.n2.set(right) : right;
        out.set(left);
        return add(out, r, draft);
    }

    public Uint256 subtract(Uint256 left, Uint256 right) {
        checkValue(left);
        checkValue(right);

        normalize(left);
        Uint256 r = right;
        if (right.compareTo(m0, m1, m2, m3) >= 0) {
            r = right.copy().mod(modulus);
        }
        left.subtract(r);

        if (left.isOverflow()) {
            left.add(modulus);
        }

        return left.clearOverflow();
    }

    public Uint256 subtract(Uint256 left, Uint256 right, ModDraft draft) {
        checkValue(left);
        checkValue(right);
        checkDraft(draft);

        normalize(left, draft);
        Uint256 r = right;
        if (right.compareTo(m0, m1, m2, m3) >= 0) {
            r = draft.n0.set(right).mod(modulus, draft.uint);
        }
        left.subtract(r);

        if (left.isOverflow()) {
            left.add(modulus);
        }

        return left.clearOverflow();
    }

    public Uint256 subtract(Uint256 left, Uint256 right, Uint256 out, ModDraft draft) {
        checkValue(left);
        checkValue(right);
        checkValue(out);
        checkDraft(draft);

        Uint256 r = out == right ? draft.n2.set(right) : right;
        out.set(left);
        return subtract(out, r, draft);
    }

    public Uint256 negate(Uint256 value) {
        normalize(value);
        return negateNormalized(value);
    }

    private Uint256 negateNormalized(Uint256 value) {
        if (value.isZero()) {
            return value;
        }
        long v0 = value.limb(0);
        long v1 = value.limb(1);
        long v2 = value.limb(2);
        long v3 = value.limb(3);

        long r0 = m0 - v0;
        long b = borrow(m0, v0);

        long t1 = m1 - b;
        b = borrow(m1, b);
        long r1 = t1 - v1;
        b += borrow(t1, v1);

        long t2 = m2 - b;
        b = borrow(m2, b);
        long r2 = t2 - v2;
        b += borrow(t2, v2);

        long t3 = m3 - b;
        long r3 = t3 - v3;

        return value.set(r0, r1, r2, r3).clearOverflow();
    }

    public Uint256 negate(Uint256 value, ModDraft draft) {
        checkDraft(draft);
        checkValue(value);
        normalize(value, draft);
        return negateNormalized(value);
    }

    public Uint256 negate(Uint256 value, Uint256 out, ModDraft draft) {
        checkValue(value);
        checkValue(out);
        checkDraft(draft);

        out.set(value);
        return negate(out, draft);
    }

    public Uint256 multiply(Uint256 left, Uint256 right) {
        checkValue(left);
        checkValue(right);

        Uint256 a = left;
        Uint256 b = right;
        if (left.compareTo(m0, m1, m2, m3) >= 0) {
            a = left.copy().mod(modulus);
        }
        if (right.compareTo(m0, m1, m2, m3) >= 0) {
            b = right.copy().mod(modulus);
        }

        long[] z = new long[Uint512.LIMB_SIZE];
        Uint256Core.mul(z, 0,
                a.limb(0), a.limb(1), a.limb(2), a.limb(3),
                b.limb(0), b.limb(1), b.limb(2), b.limb(3));
        return reduce(z);
    }

    public Uint256 multiply(Uint256 left, Uint256 right, Uint256 out, ModDraft draft) {
        checkValue(left);
        checkValue(right);
        checkValue(out);
        checkDraft(draft);

        Uint256 a = left;
        Uint256 b = right;
        if (left.compareTo(m0, m1, m2, m3) >= 0) {
            a = draft.n0.set(left).mod(modulus, draft.uint);
        }
        if (right.compareTo(m0, m1, m2, m3) >= 0) {
            b = draft.n1.set(right).mod(modulus, draft.uint);
        }

        long[] product = draft.product.limbs();
        Uint256Core.mul(product, 0,
                a.limb(0), a.limb(1), a.limb(2), a.limb(3),
                b.limb(0), b.limb(1), b.limb(2), b.limb(3));
        return reduce(product, out, draft);
    }

    public Uint256 square(Uint256 value) {
        checkValue(value);

        Uint256 a = value;
        if (value.compareTo(m0, m1, m2, m3) >= 0) {
            a = value.copy().mod(modulus);
        }

        long[] z = new long[Uint512.LIMB_SIZE];
        Uint256Core.mul(z, 0,
                a.limb(0), a.limb(1), a.limb(2), a.limb(3),
                a.limb(0), a.limb(1), a.limb(2), a.limb(3));
        return reduce(z);
    }

    public Uint256 square(Uint256 value, Uint256 out, ModDraft draft) {
        checkValue(value);
        checkValue(out);
        checkDraft(draft);

        Uint256 a = value;
        if (value.compareTo(m0, m1, m2, m3) >= 0) {
            a = draft.n0.set(value).mod(modulus, draft.uint);
        }

        long[] product = draft.product.limbs();
        Uint256Core.mul(product, 0,
                a.limb(0), a.limb(1), a.limb(2), a.limb(3),
                a.limb(0), a.limb(1), a.limb(2), a.limb(3));
        return reduce(product, out, draft);
    }

    public Uint256 inverse(Uint256 value) {
        return inverse(value, Uint256.zero(), new ModDraft());
    }

    public Uint256 inverse(Uint256 value, Uint256 out, ModDraft draft) {
        checkValue(value);
        checkValue(out);
        checkDraft(draft);

        Uint256 a = draft.powBase.set(value).mod(modulus, draft.uint);
        if (a.isZero()) {
            throw new GmSSLException("Zero has no modular inverse");
        }

        Uint256 exponent = draft.powExponent.set(modulus).subtract(draft.powTwo).clearOverflow();
        return pow(a, exponent, out, draft);
    }

    public Uint256 inverseEuclid(Uint256 value) {
        return inverseEuclid(value, Uint256.zero(), new ModDraft());
    }

    public Uint256 inverseEuclid(Uint256 value, Uint256 out, ModDraft draft) {
        checkValue(value);
        checkValue(out);
        checkDraft(draft);

        Uint256 a = draft.n0.set(value).mod(modulus, draft.uint);
        if (a.isZero()) {
            throw new GmSSLException("Zero has no modular inverse");
        }
        BigInteger inv = toBigInteger(a).modInverse(toBigInteger(modulus));
        return out.setBytes(toFixedBytes(inv.and(MASK_256), Uint256.BYTE_SIZE)).clearOverflow();
    }

    public Uint256 inverseBinaryGcd(Uint256 value) {
        return inverseBinaryGcd(value, Uint256.zero(), new ModDraft());
    }

    public Uint256 inverseBinaryGcd(Uint256 value, Uint256 out, ModDraft draft) {
        checkValue(value);
        checkValue(out);
        checkDraft(draft);

        Uint256 a = draft.n0.set(value).mod(modulus, draft.uint);
        if (a.isZero()) {
            throw new GmSSLException("Zero has no modular inverse");
        }
        if (modulus.isEven()) {
            return inverseEuclid(a, out, draft);
        }

        BigInteger m = toBigInteger(modulus);
        BigInteger u = toBigInteger(a);
        BigInteger v = m;
        BigInteger x1 = BigInteger.ONE;
        BigInteger x2 = BigInteger.ZERO;

        while (!u.equals(BigInteger.ONE) && !v.equals(BigInteger.ONE)) {
            while (!u.testBit(0)) {
                u = u.shiftRight(1);
                x1 = halveMod(x1, m);
            }
            while (!v.testBit(0)) {
                v = v.shiftRight(1);
                x2 = halveMod(x2, m);
            }
            if (u.compareTo(v) >= 0) {
                u = u.subtract(v);
                x1 = x1.subtract(x2);
            } else {
                v = v.subtract(u);
                x2 = x2.subtract(x1);
            }
        }

        BigInteger result = u.equals(BigInteger.ONE) ? x1 : x2;
        return out.setBytes(toFixedBytes(result.mod(m).and(MASK_256), Uint256.BYTE_SIZE)).clearOverflow();
    }

    public Uint256 conditionalSubtractMod(Uint256 value, Uint256 out, ModDraft draft) {
        checkValue(value);
        checkValue(out);
        checkDraft(draft);

        Uint256 original = out == value ? draft.n2.set(value) : value;
        Uint256 reduced = draft.n0.set(value).subtract(modulus);
        int selectReduced = reduced.isOverflow() ? 0 : 1;
        return select(selectReduced, reduced, original, out).clearOverflow();
    }

    public Uint256 conditionalAddMod(Uint256 value, int mask, Uint256 out, ModDraft draft) {
        checkValue(value);
        checkValue(out);
        checkDraft(draft);

        Uint256 original = out == value ? draft.n2.set(value) : value;
        Uint256 added = draft.n0.set(value).add(modulus);
        if (added.isOverflow() || added.compareTo(m0, m1, m2, m3) >= 0) {
            added.subtract(modulus);
        }
        return select(mask, added, original, out).clearOverflow();
    }

    public Uint256 pow(Uint256 value, Uint256 exponent) {
        return pow(value, exponent, Uint256.zero(), new ModDraft());
    }

    public Uint256 pow(Uint256 value, Uint256 exponent, Uint256 out, ModDraft draft) {
        checkValue(value);
        checkValue(exponent);
        checkValue(out);
        checkDraft(draft);

        Uint256 base = draft.powBase.set(value).mod(modulus, draft.uint);
        Uint256 e = draft.powExponent.set(exponent);
        Uint256 result = draft.powResult.set(1, 0, 0, 0);
        Uint256 temp = draft.powTemp;

        while (!e.isZero()) {
            if (e.isOdd()) {
                multiply(result, base, temp, draft);
                result.set(temp);
            }
            e.shiftRightOne();
            if (!e.isZero()) {
                square(base, temp, draft);
                base.set(temp);
            }
        }

        return out.set(result).clearOverflow();
    }

    public void batchInverse(Uint256[] values, Uint256[] out, ModDraft draft) {
        if (values == null) {
            throw new GmSSLException("Null uint256 values");
        }
        batchInverse(values, 0, values.length, out, 0, draft);
    }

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
            checkValue(value);
            Uint256 prefix = out[outOffset + i];
            if (prefix == null) {
                prefix = Uint256.zero();
                out[outOffset + i] = prefix;
            }
            normalize(value, prefix, draft);
            if (prefix.isZero()) {
                throw new GmSSLException("Zero has no modular inverse");
            }
            if (i > 0) {
                multiply(out[outOffset + i - 1], prefix, prefix, draft);
            }
        }

        Uint256 inv = draft.batchInv;
        Uint256 temp = draft.batchTemp;
        inverse(out[outOffset + length - 1], inv, draft);

        for (int i = length - 1; i > 0; i--) {
            multiply(inv, out[outOffset + i - 1], temp, draft);
            multiply(inv, values[offset + i], inv, draft);
            out[outOffset + i].set(temp);
        }
        out[outOffset].set(inv);
    }

    public Uint256 reduce(Uint512 value) {
        if (value == null) {
            throw new GmSSLException("Null uint512 value");
        }
        if (value.highIsZero()) {
            return value.lowTo(Uint256.zero()).mod(modulus).clearOverflow();
        }

        long r0 = 0;
        long r1 = 0;
        long r2 = 0;
        long r3 = 0;
        for (int i = Uint512.BIT_SIZE - 1; i >= 0; i--) {
            boolean carry = r3 < 0;
            r3 = (r3 << 1) | (r2 >>> 63);
            r2 = (r2 << 1) | (r1 >>> 63);
            r1 = (r1 << 1) | (r0 >>> 63);
            r0 <<= 1;

            if (((value.limb(i >>> 6) >>> (i & 63)) & 1L) != 0) {
                r0 |= 1L;
            }
            if (carry || compare(r0, r1, r2, r3, m0, m1, m2, m3) >= 0) {
                long v0 = r0 - m0;
                long b = borrow(r0, m0);

                long t1 = r1 - b;
                b = borrow(r1, b);
                long v1 = t1 - m1;
                b += borrow(t1, m1);

                long t2 = r2 - b;
                b = borrow(r2, b);
                long v2 = t2 - m2;
                b += borrow(t2, m2);

                long t3 = r3 - b;
                long v3 = t3 - m3;

                r0 = v0;
                r1 = v1;
                r2 = v2;
                r3 = v3;
            }
        }

        return Uint256.of(r0, r1, r2, r3);
    }

    public Uint256 reduce(Uint512 value, Uint256 out, ModDraft draft) {
        if (value == null) {
            throw new GmSSLException("Null uint512 value");
        }
        checkValue(out);
        checkDraft(draft);

        if (value.highIsZero()) {
            return value.lowTo(out).mod(modulus, draft.uint).clearOverflow();
        }

        long r0 = 0;
        long r1 = 0;
        long r2 = 0;
        long r3 = 0;
        for (int i = Uint512.BIT_SIZE - 1; i >= 0; i--) {
            boolean carry = r3 < 0;
            r3 = (r3 << 1) | (r2 >>> 63);
            r2 = (r2 << 1) | (r1 >>> 63);
            r1 = (r1 << 1) | (r0 >>> 63);
            r0 <<= 1;

            if (((value.limb(i >>> 6) >>> (i & 63)) & 1L) != 0) {
                r0 |= 1L;
            }
            if (carry || compare(r0, r1, r2, r3, m0, m1, m2, m3) >= 0) {
                long v0 = r0 - m0;
                long b = borrow(r0, m0);

                long t1 = r1 - b;
                b = borrow(r1, b);
                long v1 = t1 - m1;
                b += borrow(t1, m1);

                long t2 = r2 - b;
                b = borrow(r2, b);
                long v2 = t2 - m2;
                b += borrow(t2, m2);

                long t3 = r3 - b;
                long v3 = t3 - m3;

                r0 = v0;
                r1 = v1;
                r2 = v2;
                r3 = v3;
            }
        }

        return out.set(r0, r1, r2, r3).clearOverflow();
    }

    @Override
    public boolean modSqrt(Uint256 x, Uint256 y, ModDraft draft) {
        checkValue(x);
        checkValue(y);
        checkDraft(draft);

        if(modulus.isEven()) {
            throw new GmSSLException("Modular square root requires odd prime modulus");
        }

        Uint256 a = draft.n0.set(x).mod(modulus, draft.uint).clearOverflow();
        if(a.isZero()) {
            y.set(0, 0, 0, 0).clearOverflow();
            return true;
        }

        if((m0 & 3L) == 3L) {
            Uint256 e = draft.powExponent.set(modulus);
            e.shiftRightOne();
            e.shiftRightOne();
            e.add(draft.powResult.set(1, 0, 0, 0)).clearOverflow();

            pow(a, e, y, draft);
            return verifySqrt(a, y, draft);
        }

        if ((m0 & 7L) == 5L) {
            return modSqrtP5Mod8(a, y, draft);
        }

        return modSqrtTonelliShanks(a, y, draft);
    }

    private boolean modSqrtP5Mod8(Uint256 a, Uint256 y, ModDraft draft) {
        Uint256 twoA = draft.n1;
        Uint256 t = draft.n2;
        Uint256 one = draft.powResult.set(1, 0, 0, 0);

        add(a, a, twoA, draft);

        Uint256 e = draft.powExponent.set(modulus);
        e.subtract(draft.powTemp.set(5, 0, 0, 0)).clearOverflow();
        e.shiftRightOne();
        e.shiftRightOne();
        e.shiftRightOne();

        pow(twoA, e, y, draft);

        square(y, t, draft);
        multiply(t, twoA, t, draft);

        subtract(t, one, t, draft);

        multiply(y, a, y, draft);
        multiply(y, t, y, draft);

        return verifySqrt(a, y, draft);
    }

    private boolean modSqrtTonelliShanks(Uint256 a, Uint256 y, ModDraft draft) {

        if (!isQuadraticResidueNonZero(a, draft)) {
            return false;
        }

        Uint256 one = draft.powResult.set(1, 0, 0, 0);

        Uint256 q = draft.batchTemp.set(modulus);
        q.subtract(one).clearOverflow();

        int s = 0;
        while (q.isEven()) {
            q.shiftRightOne();
            s++;
        }

        if (s == 1) {
            Uint256 e = draft.powExponent.set(modulus);
            e.shiftRightOne();
            e.shiftRightOne();
            e.add(one).clearOverflow();

            pow(a, e, y, draft);
            return verifySqrt(a, y, draft);
        }

        Uint256 z = draft.batchInv.set(2, 0, 0, 0);
        while (isQuadraticResidueNonZero(z, draft)) {
            add(z, one, z, draft);
        }

        Uint256 c = draft.n2;
        Uint256 t = draft.n1;
        Uint256 b = draft.batchInv;
        pow(z, q, c, draft);
        Uint256 e = draft.powExponent.set(q);
        e.add(one).clearOverflow();
        e.shiftRightOne();
        pow(a, e, y, draft);
        pow(a, q, t, draft);
        int m = s;
        while (!isOne(t)) {
            b.set(t);

            int i = 0;
            while (!isOne(b) && i < m) {
                square(b, b, draft);
                i++;
            }

            if (i == m) {
                return false;
            }

            b.set(c);
            for (int j = 0; j < m - i - 1; j++) {
                square(b, b, draft);
            }

            multiply(y, b, y, draft);
            square(b, c, draft);
            multiply(t, c, t, draft);

            m = i;
        }

        return verifySqrt(a, y, draft);
    }

    private boolean isQuadraticResidueNonZero(Uint256 a, ModDraft draft) {
        Uint256 one = draft.powResult.set(1, 0, 0, 0);

        Uint256 e = draft.powExponent.set(modulus);
        e.subtract(one).clearOverflow();
        e.shiftRightOne();

        Uint256 r = draft.n1;
        pow(a, e, r, draft);

        return isOne(r);
    }

    private boolean verifySqrt(Uint256 x, Uint256 y, ModDraft draft) {
        Uint256 yy = draft.n1;

        square(y, yy, draft);

        return equalsUint256(yy, x);
    }

    private static boolean isOne(Uint256 x) {
        return x.limb(0) == 1L
                && x.limb(1) == 0L
                && x.limb(2) == 0L
                && x.limb(3) == 0L;
    }

    private static boolean equalsUint256(Uint256 a, Uint256 b) {
        return a.limb(0) == b.limb(0)
                && a.limb(1) == b.limb(1)
                && a.limb(2) == b.limb(2)
                && a.limb(3) == b.limb(3);
    }

    private Uint256 reduce(long[] value) {
        if ((value[4] | value[5] | value[6] | value[7]) == 0) {
            return Uint256.of(value[0], value[1], value[2], value[3]).mod(modulus).clearOverflow();
        }

        long r0 = 0;
        long r1 = 0;
        long r2 = 0;
        long r3 = 0;
        for (int i = Uint512.BIT_SIZE - 1; i >= 0; i--) {
            boolean carry = r3 < 0;
            r3 = (r3 << 1) | (r2 >>> 63);
            r2 = (r2 << 1) | (r1 >>> 63);
            r1 = (r1 << 1) | (r0 >>> 63);
            r0 <<= 1;

            if (((value[i >>> 6] >>> (i & 63)) & 1L) != 0) {
                r0 |= 1L;
            }
            if (carry || compare(r0, r1, r2, r3, m0, m1, m2, m3) >= 0) {
                long v0 = r0 - m0;
                long b = borrow(r0, m0);

                long t1 = r1 - b;
                b = borrow(r1, b);
                long v1 = t1 - m1;
                b += borrow(t1, m1);

                long t2 = r2 - b;
                b = borrow(r2, b);
                long v2 = t2 - m2;
                b += borrow(t2, m2);

                long t3 = r3 - b;
                long v3 = t3 - m3;

                r0 = v0;
                r1 = v1;
                r2 = v2;
                r3 = v3;
            }
        }

        return Uint256.of(r0, r1, r2, r3);
    }

    private Uint256 reduce(long[] value, Uint256 out, ModDraft draft) {
        if ((value[4] | value[5] | value[6] | value[7]) == 0) {
            return out.set(value[0], value[1], value[2], value[3]).mod(modulus, draft.uint).clearOverflow();
        }

        long r0 = 0;
        long r1 = 0;
        long r2 = 0;
        long r3 = 0;
        for (int i = Uint512.BIT_SIZE - 1; i >= 0; i--) {
            boolean carry = r3 < 0;
            r3 = (r3 << 1) | (r2 >>> 63);
            r2 = (r2 << 1) | (r1 >>> 63);
            r1 = (r1 << 1) | (r0 >>> 63);
            r0 <<= 1;

            if (((value[i >>> 6] >>> (i & 63)) & 1L) != 0) {
                r0 |= 1L;
            }
            if (carry || compare(r0, r1, r2, r3, m0, m1, m2, m3) >= 0) {
                long v0 = r0 - m0;
                long b = borrow(r0, m0);

                long t1 = r1 - b;
                b = borrow(r1, b);
                long v1 = t1 - m1;
                b += borrow(t1, m1);

                long t2 = r2 - b;
                b = borrow(r2, b);
                long v2 = t2 - m2;
                b += borrow(t2, m2);

                long t3 = r3 - b;
                long v3 = t3 - m3;

                r0 = v0;
                r1 = v1;
                r2 = v2;
                r3 = v3;
            }
        }

        return out.set(r0, r1, r2, r3).clearOverflow();
    }

    private static void checkValue(Uint256 value) {
        if (value == null) {
            throw new GmSSLException("Null uint256 value");
        }
    }

    private static void checkModulus(Uint256 modulus) {
        checkValue(modulus);
        if (modulus.compareTo(1, 0, 0, 0) <= 0) {
            throw new GmSSLException("Invalid modulus");
        }
    }

    private static void checkDraft(ModDraft draft) {
        if (draft == null) {
            throw new GmSSLException("Null mod draft");
        }
    }

    private static void checkArrayRange(Uint256[] values, int offset, int length, String message) {
        if (values == null || offset < 0 || length < 0 || offset > values.length - length) {
            throw new GmSSLException(message);
        }
    }

    private static boolean rangesOverlap(Uint256[] left, int leftOffset, Uint256[] right, int rightOffset, int length) {
        return left == right && leftOffset < rightOffset + length && rightOffset < leftOffset + length;
    }

    private static Uint256 select(int mask, Uint256 a, Uint256 b, Uint256 out) {
        long m = -((long) (mask & 1));
        return out.set(
                (a.limb(0) & m) | (b.limb(0) & ~m),
                (a.limb(1) & m) | (b.limb(1) & ~m),
                (a.limb(2) & m) | (b.limb(2) & ~m),
                (a.limb(3) & m) | (b.limb(3) & ~m)
        );
    }

    private static BigInteger toBigInteger(Uint256 value) {
        return new BigInteger(1, value.toBytes());
    }

    private static BigInteger halveMod(BigInteger value, BigInteger modulus) {
        if (value.testBit(0)) {
            value = value.add(modulus);
        }
        return value.shiftRight(1);
    }

    private static byte[] toFixedBytes(BigInteger value, int length) {
        byte[] bytes = value.toByteArray();
        byte[] fixed = new byte[length];
        int copyLen = Math.min(bytes.length, fixed.length);
        System.arraycopy(bytes, bytes.length - copyLen, fixed, length - copyLen, copyLen);
        return fixed;
    }

    private static int compare(long r0, long r1, long r2, long r3, long m0, long m1, long m2, long m3) {
        return Uint256Core.cmp(r0, r1, r2, r3, m0, m1, m2, m3);
    }

    private static long borrow(long a, long b) {
        return Long.compareUnsigned(a, b) < 0 ? 1 : 0;
    }
}
