package org.yuaniho.crypto.time;

import org.yuaniho.core.Bytes;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.crypto.math.Uint512;

public final class LIConstantTime {
    private LIConstantTime() {}

    public static boolean equals(byte[] a, byte[] b) {
        if (a == null || b == null) {
            return false;
        }

        int diff = a.length ^ b.length;
        int len = Math.min(a.length, b.length);
        for (int i = 0; i < len; i++) {
            diff |= a[i] ^ b[i];
        }
        return diff == 0;
    }

    public static boolean equals(byte[] a, int aOff, byte[] b, int bOff, int len) {
        Bytes.checkRange(a, aOff, len);
        Bytes.checkRange(b, bOff, len);

        int diff = 0;
        for (int i = 0; i < len; i++) {
            diff |= a[aOff + i] ^ b[bOff + i];
        }
        return diff == 0;
    }

    public static int isZero(int x) {
        return ((x | -x) >>> 31) ^ 1;
    }

    public static int isNonZero(int x) {
        return (x | -x) >>> 31;
    }

    public static int isZero(long x) {
        return (int) (((x | -x) >>> 63) ^ 1);
    }

    public static int isNonZero(long x) {
        return (int) ((x | -x) >>> 63);
    }

    public static int equal(int a, int b) {
        return isZero(a ^ b);
    }

    public static int equal(long a, long b) {
        return isZero(a ^ b);
    }

    public static int select(int mask, int a, int b) {
        mask = -mask;
        return (a & mask) | (b & ~mask);
    }

    public static long select(int mask, long a, long b) {
        long m = -((long) mask);
        return (a & m) | (b & ~m);
    }

    public static int isZero(Uint256 value) {
        if (value == null) {
            return 0;
        }
        return isZero(value.limb(0) | value.limb(1) | value.limb(2) | value.limb(3));
    }

    public static int equal(Uint256 a, Uint256 b) {
        if (a == null || b == null) {
            return 0;
        }
        long diff = a.limb(0) ^ b.limb(0);
        diff |= a.limb(1) ^ b.limb(1);
        diff |= a.limb(2) ^ b.limb(2);
        diff |= a.limb(3) ^ b.limb(3);
        return isZero(diff);
    }

    public static boolean equals(Uint256 a, Uint256 b) {
        return equal(a, b) == 1;
    }

    public static Uint256 select(int mask, Uint256 a, Uint256 b, Uint256 out) {
        checkUint256(a);
        checkUint256(b);
        checkUint256(out);

        return out.set(
                select(mask, a.limb(0), b.limb(0)),
                select(mask, a.limb(1), b.limb(1)),
                select(mask, a.limb(2), b.limb(2)),
                select(mask, a.limb(3), b.limb(3))
        );
    }

    public static void swap(int mask, Uint256 a, Uint256 b) {
        checkUint256(a);
        checkUint256(b);

        long m = -((long) mask);
        long x0 = (a.limb(0) ^ b.limb(0)) & m;
        long x1 = (a.limb(1) ^ b.limb(1)) & m;
        long x2 = (a.limb(2) ^ b.limb(2)) & m;
        long x3 = (a.limb(3) ^ b.limb(3)) & m;
        a.set(a.limb(0) ^ x0, a.limb(1) ^ x1, a.limb(2) ^ x2, a.limb(3) ^ x3);
        b.set(b.limb(0) ^ x0, b.limb(1) ^ x1, b.limb(2) ^ x2, b.limb(3) ^ x3);
    }

    public static int isZero(Uint512 value) {
        if (value == null) {
            return 0;
        }
        long diff = 0;
        for (int i = 0; i < Uint512.LIMB_SIZE; i++) {
            diff |= value.limb(i);
        }
        return isZero(diff);
    }

    public static int equal(Uint512 a, Uint512 b) {
        if (a == null || b == null) {
            return 0;
        }
        long diff = 0;
        for (int i = 0; i < Uint512.LIMB_SIZE; i++) {
            diff |= a.limb(i) ^ b.limb(i);
        }
        return isZero(diff);
    }

    public static boolean equals(Uint512 a, Uint512 b) {
        return equal(a, b) == 1;
    }

    public static Uint512 select(int mask, Uint512 a, Uint512 b, Uint512 out) {
        checkUint512(a);
        checkUint512(b);
        checkUint512(out);

        return out.set(
                select(mask, a.limb(0), b.limb(0)),
                select(mask, a.limb(1), b.limb(1)),
                select(mask, a.limb(2), b.limb(2)),
                select(mask, a.limb(3), b.limb(3)),
                select(mask, a.limb(4), b.limb(4)),
                select(mask, a.limb(5), b.limb(5)),
                select(mask, a.limb(6), b.limb(6)),
                select(mask, a.limb(7), b.limb(7))
        );
    }

    public static void swap(int mask, Uint512 a, Uint512 b) {
        checkUint512(a);
        checkUint512(b);

        long m = -((long) mask);
        long x0 = (a.limb(0) ^ b.limb(0)) & m;
        long x1 = (a.limb(1) ^ b.limb(1)) & m;
        long x2 = (a.limb(2) ^ b.limb(2)) & m;
        long x3 = (a.limb(3) ^ b.limb(3)) & m;
        long x4 = (a.limb(4) ^ b.limb(4)) & m;
        long x5 = (a.limb(5) ^ b.limb(5)) & m;
        long x6 = (a.limb(6) ^ b.limb(6)) & m;
        long x7 = (a.limb(7) ^ b.limb(7)) & m;
        a.set(
                a.limb(0) ^ x0, a.limb(1) ^ x1, a.limb(2) ^ x2, a.limb(3) ^ x3,
                a.limb(4) ^ x4, a.limb(5) ^ x5, a.limb(6) ^ x6, a.limb(7) ^ x7
        );
        b.set(
                b.limb(0) ^ x0, b.limb(1) ^ x1, b.limb(2) ^ x2, b.limb(3) ^ x3,
                b.limb(4) ^ x4, b.limb(5) ^ x5, b.limb(6) ^ x6, b.limb(7) ^ x7
        );
    }

    private static void checkUint256(Uint256 value) {
        if (value == null) {
            throw new org.yuaniho.core.GmSSLException("Null uint256 value");
        }
    }

    private static void checkUint512(Uint512 value) {
        if (value == null) {
            throw new org.yuaniho.core.GmSSLException("Null uint512 value");
        }
    }
}
