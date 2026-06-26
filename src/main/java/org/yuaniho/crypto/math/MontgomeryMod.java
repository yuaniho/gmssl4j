package org.yuaniho.crypto.math;

import org.yuaniho.core.GmSSLException;

import java.math.BigInteger;
import java.util.Arrays;

public final class MontgomeryMod {
    private static final BigInteger MASK_256 = BigInteger.ONE.shiftLeft(Uint256.BIT_SIZE).subtract(BigInteger.ONE);

    private final Uint256 modulus;
    private final long m0;
    private final long m1;
    private final long m2;
    private final long m3;
    private final long n0Inv;
    private final Uint256 r2;

    public MontgomeryMod(Uint256 modulus) {
        checkModulus(modulus);
        this.modulus = modulus.copy().clearOverflow();
        this.m0 = this.modulus.limb(0);
        this.m1 = this.modulus.limb(1);
        this.m2 = this.modulus.limb(2);
        this.m3 = this.modulus.limb(3);
        this.n0Inv = montgomeryN0Inv(m0);
        this.r2 = fromBigInteger(BigInteger.ONE.shiftLeft(Uint256.BIT_SIZE * 2).mod(toBigInteger(this.modulus)));
    }

    public static MontgomeryMod of(Uint256 modulus) {
        return new MontgomeryMod(modulus);
    }

    public Uint256 modulus() {
        return modulus.copy();
    }

    public Uint256 toMontgomery(Uint256 value) {
        return toMontgomery(value, Uint256.zero(), new ModDraft());
    }

    public Uint256 toMontgomery(Uint256 value, Uint256 out, ModDraft draft) {
        checkValue(value);
        checkValue(out);
        checkDraft(draft);

        Uint256 x = value;
        if (value.compareTo(m0, m1, m2, m3) >= 0) {
            x = draft.n0.set(value).mod(modulus, draft.uint);
        }
        return multiply(x, r2, out, draft);
    }

    public Uint256 fromMontgomery(Uint256 value) {
        return fromMontgomery(value, Uint256.zero(), new ModDraft());
    }

    public Uint256 fromMontgomery(Uint256 value, Uint256 out, ModDraft draft) {
        checkValue(value);
        checkValue(out);
        checkDraft(draft);

        long[] work = draft.montgomery;
        Arrays.fill(work, 0);
        work[0] = value.limb(0);
        work[1] = value.limb(1);
        work[2] = value.limb(2);
        work[3] = value.limb(3);
        return reduce(work, out);
    }

    public Uint256 multiply(Uint256 left, Uint256 right) {
        return multiply(left, right, Uint256.zero(), new ModDraft());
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

        long[] work = draft.montgomery;
        Arrays.fill(work, 0);
        Uint256Core.mul(work, 0,
                a.limb(0), a.limb(1), a.limb(2), a.limb(3),
                b.limb(0), b.limb(1), b.limb(2), b.limb(3));
        return reduce(work, out);
    }

    public Uint256 square(Uint256 value) {
        return square(value, Uint256.zero(), new ModDraft());
    }

    public Uint256 square(Uint256 value, Uint256 out, ModDraft draft) {
        return multiply(value, value, out, draft);
    }

    private Uint256 reduce(long[] work, Uint256 out) {
        for (int i = 0; i < Uint256.LIMB_SIZE; i++) {
            long u = work[i] * n0Inv;
            Uint256Core.addProduct(work, i, u, m0);
            Uint256Core.addProduct(work, i + 1, u, m1);
            Uint256Core.addProduct(work, i + 2, u, m2);
            Uint256Core.addProduct(work, i + 3, u, m3);
        }

        long r0 = work[4];
        long r1 = work[5];
        long r2 = work[6];
        long r3 = work[7];
        if (work[8] != 0 || Uint256Core.cmp(r0, r1, r2, r3, m0, m1, m2, m3) >= 0) {
            Uint256Core.sub(out, r0, r1, r2, r3, m0, m1, m2, m3);
            return out.clearOverflow();
        }

        return out.set(r0, r1, r2, r3).clearOverflow();
    }

    private static long montgomeryN0Inv(long n0) {
        long x = 1;
        for (int i = 0; i < 6; i++) {
            x *= 2 - n0 * x;
        }
        return -x;
    }

    private static void checkModulus(Uint256 modulus) {
        checkValue(modulus);
        if (modulus.compareTo(1, 0, 0, 0) <= 0 || modulus.isEven()) {
            throw new GmSSLException("Invalid Montgomery modulus");
        }
    }

    private static void checkValue(Uint256 value) {
        if (value == null) {
            throw new GmSSLException("Null uint256 value");
        }
    }

    private static void checkDraft(ModDraft draft) {
        if (draft == null) {
            throw new GmSSLException("Null mod draft");
        }
    }

    private static BigInteger toBigInteger(Uint256 value) {
        return new BigInteger(1, value.toBytes());
    }

    private static Uint256 fromBigInteger(BigInteger value) {
        byte[] bytes = value.and(MASK_256).toByteArray();
        byte[] fixed = new byte[Uint256.BYTE_SIZE];
        int copyLen = Math.min(bytes.length, fixed.length);
        System.arraycopy(bytes, bytes.length - copyLen, fixed, fixed.length - copyLen, copyLen);
        return Uint256.fromBytes(fixed);
    }
}
