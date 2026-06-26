package org.yuaniho.sm9.math;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.crypto.math.Uint256Core;

final class Sm9Montgomery {
    private static final Uint256 ONE = Uint256.one();
    private static final Uint256 R2 = Uint256.fromHex(
            "2ea795a656f62fbde479b522d6706e7b88f8105fae1a5d3f27dea312b417e2d2");

    private static final long P0 = 0xe56f9b27e351457dL;
    private static final long P1 = 0x21f2934b1a7aeedbL;
    private static final long P2 = 0xd603ab4ff58ec745L;
    private static final long P3 = 0xb640000002a3a6f1L;

    private static final long MONT_ONE0 = 0x1a9064d81caeba83L;
    private static final long MONT_ONE1 = 0xde0d6cb4e5851124L;
    private static final long MONT_ONE2 = 0x29fc54b00a7138baL;
    private static final long MONT_ONE3 = 0x49bffffffd5c590eL;

    private static final long P_PRIME0 = 0x892bc42c2f2ee42bL;
    private static final long P_PRIME1 = 0x181ae39613c8dbafL;
    private static final long P_PRIME2 = 0x966a4b291522b137L;
    private static final long P_PRIME3 = 0xafd2bac5558a13b3L;

    private Sm9Montgomery() {}

    static Uint256 toMontgomery(Uint256 value) {
        return toMontgomery(value, Uint256.zero());
    }

    static Uint256 toMontgomery(Uint256 value, Uint256 out) {
        checkValue(value);
        checkValue(out);
        return multiply(value, R2, out);
    }

    static Uint256 fromMontgomery(Uint256 value) {
        return fromMontgomery(value, Uint256.zero());
    }

    static Uint256 fromMontgomery(Uint256 value, Uint256 out) {
        checkValue(value);
        checkValue(out);
        return multiply(value, ONE, out);
    }

    static Uint256 multiply(Uint256 left, Uint256 right) {
        return multiply(left, right, Uint256.zero());
    }

    static Uint256 multiply(Uint256 left, Uint256 right, Uint256 out) {
        checkValue(left);
        checkValue(right);
        checkValue(out);

        long[] z = new long[8];
        long[] t = new long[8];
        Uint256Core.mul(z, 0,
                left.limb(0), left.limb(1), left.limb(2), left.limb(3),
                right.limb(0), right.limb(1), right.limb(2), right.limb(3));

        Uint256Core.mul(t, 0,
                z[0], z[1], z[2], z[3],
                P_PRIME0, P_PRIME1, P_PRIME2, P_PRIME3);
        Uint256Core.mul(t, 0,
                t[0], t[1], t[2], t[3],
                P0, P1, P2, P3);

        long carry = add512(z, t);
        out.set(z[4], z[5], z[6], z[7]).clearOverflow();

        if (carry != 0) {
            addMontOne(out);
        } else if (gteP(out)) {
            subP(out);
        }
        return out.clearOverflow();
    }

    static Uint256 square(Uint256 value) {
        return square(value, Uint256.zero());
    }

    static Uint256 square(Uint256 value, Uint256 out) {
        return multiply(value, value, out);
    }

    static boolean isMontgomeryOne(Uint256 value) {
        return value.limb(0) == MONT_ONE0
                && value.limb(1) == MONT_ONE1
                && value.limb(2) == MONT_ONE2
                && value.limb(3) == MONT_ONE3;
    }

    private static long add512(long[] left, long[] right) {
        long carry = 0;
        for (int i = 0; i < 8; i++) {
            long t = left[i] + carry;
            carry = Long.compareUnsigned(t, left[i]) < 0 ? 1 : 0;
            long sum = t + right[i];
            carry += Long.compareUnsigned(sum, t) < 0 ? 1 : 0;
            left[i] = sum;
        }
        return carry;
    }

    private static void addMontOne(Uint256 value) {
        long c = Uint256Core.add(value,
                value.limb(0), value.limb(1), value.limb(2), value.limb(3),
                MONT_ONE0, MONT_ONE1, MONT_ONE2, MONT_ONE3);
        if (c != 0 || gteP(value)) {
            subP(value);
        }
    }

    private static boolean gteP(Uint256 value) {
        return Uint256Core.cmp(
                value.limb(0), value.limb(1), value.limb(2), value.limb(3),
                P0, P1, P2, P3) >= 0;
    }

    private static void subP(Uint256 value) {
        Uint256Core.sub(value,
                value.limb(0), value.limb(1), value.limb(2), value.limb(3),
                P0, P1, P2, P3);
    }

    private static void checkValue(Uint256 value) {
        if (value == null) {
            throw new GmSSLException("Null SM9 Montgomery value");
        }
    }
}
