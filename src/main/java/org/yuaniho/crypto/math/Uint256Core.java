package org.yuaniho.crypto.math;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;

import java.util.Arrays;

import static org.yuaniho.core.Endian.*;

public final class Uint256Core {
    public static final int BYTE_SIZE = 32;
    public static final int LIMB_SIZE = 4;
    public static final int WIDE_LIMB_SIZE = 8;
    public static final int BIT_SIZE = 256;

    private Uint256Core() {}

    public static void fromBytes(long[] r, byte[] input) {
        fromBytes(r, 0, input, 0);
    }

    public static void fromBytes(long[] r, int roff, byte[] input, int offset) {
        checkRange(r, roff, LIMB_SIZE);
        Bytes.checkRange(input, offset, BYTE_SIZE);
        r[roff] = getLongBE(input, offset + 24);
        r[roff + 1] = getLongBE(input, offset + 16);
        r[roff + 2] = getLongBE(input, offset + 8);
        r[roff + 3] = getLongBE(input, offset);
    }

    public static void toBytes(long[] x, byte[] output) {
        toBytes(x, 0, output, 0);
    }

    public static void toBytes(long[] x, int xoff, byte[] output, int offset) {
        checkRange(x, xoff, LIMB_SIZE);
        Bytes.checkRange(output, offset, BYTE_SIZE);
        putLongBE(output, offset, x[xoff + 3]);
        putLongBE(output, offset + 8, x[xoff + 2]);
        putLongBE(output, offset + 16, x[xoff + 1]);
        putLongBE(output, offset + 24, x[xoff]);
    }

    public static void fromUint256(long[] r, Uint256 value) {
        fromUint256(r, 0, value);
    }

    public static void fromUint256(long[] r, int roff, Uint256 value) {
        checkRange(r, roff, LIMB_SIZE);
        checkValue(value);
        r[roff] = value.limb(0);
        r[roff + 1] = value.limb(1);
        r[roff + 2] = value.limb(2);
        r[roff + 3] = value.limb(3);
    }

    public static Uint256 toUint256(long[] x) {
        return toUint256(x, 0);
    }

    public static Uint256 toUint256(long[] x, int xoff) {
        checkRange(x, xoff, LIMB_SIZE);
        return Uint256.of(x[xoff], x[xoff + 1], x[xoff + 2], x[xoff + 3]);
    }

    public static Uint512 toUint512(long[] x) {
        return toUint512(x, 0);
    }

    public static Uint512 toUint512(long[] x, int xoff) {
        checkRange(x, xoff, WIDE_LIMB_SIZE);
        return Uint512.of(
                x[xoff],
                x[xoff + 1],
                x[xoff + 2],
                x[xoff + 3],
                x[xoff + 4],
                x[xoff + 5],
                x[xoff + 6],
                x[xoff + 7]
        );
    }

    public static void copy(long[] r, long[] x) {
        copy(r, 0, x, 0);
    }

    public static void copy(long[] r, int roff, long[] x, int xoff) {
        checkRange(r, roff, LIMB_SIZE);
        checkRange(x, xoff, LIMB_SIZE);
        r[roff] = x[xoff];
        r[roff + 1] = x[xoff + 1];
        r[roff + 2] = x[xoff + 2];
        r[roff + 3] = x[xoff + 3];
    }

    public static void copyWide(long[] r, int roff, long[] x, int xoff) {
        checkRange(r, roff, WIDE_LIMB_SIZE);
        checkRange(x, xoff, WIDE_LIMB_SIZE);
        for (int i = 0; i < WIDE_LIMB_SIZE; i++) {
            r[roff + i] = x[xoff + i];
        }
    }

    public static void clear(long[] x) {
        clear(x, 0);
    }

    public static void clear(long[] x, int xoff) {
        checkRange(x, xoff, LIMB_SIZE);
        Arrays.fill(x, xoff, xoff + LIMB_SIZE, 0);
    }

    public static void clearWide(long[] x, int xoff) {
        checkRange(x, xoff, WIDE_LIMB_SIZE);
        Arrays.fill(x, xoff, xoff + WIDE_LIMB_SIZE, 0);
    }

    public static boolean isZero(long[] x) {
        return isZero(x, 0);
    }

    public static boolean isZero(long[] x, int xoff) {
        checkRange(x, xoff, LIMB_SIZE);
        return (x[xoff] | x[xoff + 1] | x[xoff + 2] | x[xoff + 3]) == 0;
    }

    public static boolean isOne(long[] x) {
        return isOne(x, 0);
    }

    public static boolean isOne(long[] x, int xoff) {
        checkRange(x, xoff, LIMB_SIZE);
        return x[xoff] == 1 && (x[xoff + 1] | x[xoff + 2] | x[xoff + 3]) == 0;
    }

    public static boolean isOdd(long[] x) {
        return isOdd(x, 0);
    }

    public static boolean isOdd(long[] x, int xoff) {
        checkRange(x, xoff, LIMB_SIZE);
        return (x[xoff] & 1) != 0;
    }

    public static int bitLength(long[] x) {
        return bitLength(x, 0);
    }

    public static int bitLength(long[] x, int xoff) {
        checkRange(x, xoff, LIMB_SIZE);
        return bitLength(x[xoff], x[xoff + 1], x[xoff + 2], x[xoff + 3]);
    }

    public static int bitLength(long x0, long x1, long x2, long x3) {
        if (x3 != 0) {
            return 192 + (Long.SIZE - Long.numberOfLeadingZeros(x3));
        }
        if (x2 != 0) {
            return 128 + (Long.SIZE - Long.numberOfLeadingZeros(x2));
        }
        if (x1 != 0) {
            return 64 + (Long.SIZE - Long.numberOfLeadingZeros(x1));
        }
        if (x0 != 0) {
            return Long.SIZE - Long.numberOfLeadingZeros(x0);
        }
        return 0;
    }

    public static boolean testBit(long[] x, int bitIndex) {
        return testBit(x, 0, bitIndex);
    }

    public static boolean testBit(long[] x, int xoff, int bitIndex) {
        checkRange(x, xoff, LIMB_SIZE);
        if (bitIndex < 0 || bitIndex >= BIT_SIZE) {
            throw new GmSSLException("uint256 bit index out of range");
        }
        return (x[xoff + (bitIndex >>> 6)] & (1L << (bitIndex & 63))) != 0;
    }

    public static int cmp(long[] a, long[] b) {
        return cmp(a, 0, b, 0);
    }

    public static int cmp(long[] a, int aoff, long[] b, int boff) {
        checkRange(a, aoff, LIMB_SIZE);
        checkRange(b, boff, LIMB_SIZE);

        return cmpUnchecked(a, aoff, b[boff], b[boff + 1], b[boff + 2], b[boff + 3]);
    }

    public static int cmp(long[] a, int aoff, long b0, long b1, long b2, long b3) {
        checkRange(a, aoff, LIMB_SIZE);
        return cmpUnchecked(a, aoff, b0, b1, b2, b3);
    }

    public static int cmp(long a0, long a1, long a2, long a3, long b0, long b1, long b2, long b3) {
        int c = Long.compareUnsigned(a3, b3);
        if (c != 0) {
            return c;
        }
        c = Long.compareUnsigned(a2, b2);
        if (c != 0) {
            return c;
        }
        c = Long.compareUnsigned(a1, b1);
        if (c != 0) {
            return c;
        }
        return Long.compareUnsigned(a0, b0);
    }

    private static int cmpUnchecked(long[] a, int aoff, long b0, long b1, long b2, long b3) {
        int c = Long.compareUnsigned(a[aoff + 3], b3);
        if (c != 0) {
            return c;
        }
        c = Long.compareUnsigned(a[aoff + 2], b2);
        if (c != 0) {
            return c;
        }
        c = Long.compareUnsigned(a[aoff + 1], b1);
        if (c != 0) {
            return c;
        }
        return Long.compareUnsigned(a[aoff], b0);
    }

    public static boolean equal(long[] a, long[] b) {
        return equal(a, 0, b, 0);
    }

    public static boolean equal(long[] a, int aoff, long[] b, int boff) {
        checkRange(a, aoff, LIMB_SIZE);
        checkRange(b, boff, LIMB_SIZE);
        return ((a[aoff] ^ b[boff])
                | (a[aoff + 1] ^ b[boff + 1])
                | (a[aoff + 2] ^ b[boff + 2])
                | (a[aoff + 3] ^ b[boff + 3])) == 0;
    }

    public static long add(long[] r, long[] a, long[] b) {
        return add(r, 0, a, 0, b, 0);
    }

    public static long add(long[] r, int roff, long[] a, int aoff, long[] b, int boff) {
        checkRange(r, roff, LIMB_SIZE);
        checkRange(a, aoff, LIMB_SIZE);
        checkRange(b, boff, LIMB_SIZE);

        return add(r, roff, a[aoff], a[aoff + 1], a[aoff + 2], a[aoff + 3],
                b[boff], b[boff + 1], b[boff + 2], b[boff + 3]);
    }

    public static long add(
            long[] r,
            int roff,
            long a0,
            long a1,
            long a2,
            long a3,
            long b0,
            long b1,
            long b2,
            long b3) {
        checkRange(r, roff, LIMB_SIZE);

        long r0 = a0 + b0;
        long c = carry(a0, b0, r0);

        long t1 = a1 + c;
        c = carry(a1, c, t1);
        long r1 = t1 + b1;
        c += carry(t1, b1, r1);

        long t2 = a2 + c;
        c = carry(a2, c, t2);
        long r2 = t2 + b2;
        c += carry(t2, b2, r2);

        long t3 = a3 + c;
        c = carry(a3, c, t3);
        long r3 = t3 + b3;
        c += carry(t3, b3, r3);

        r[roff] = r0;
        r[roff + 1] = r1;
        r[roff + 2] = r2;
        r[roff + 3] = r3;
        return c;
    }

    public static long add(
            Uint256 r,
            long a0,
            long a1,
            long a2,
            long a3,
            long b0,
            long b1,
            long b2,
            long b3) {
        checkValue(r);

        long r0 = a0 + b0;
        long c = carry(a0, b0, r0);

        long t1 = a1 + c;
        c = carry(a1, c, t1);
        long r1 = t1 + b1;
        c += carry(t1, b1, r1);

        long t2 = a2 + c;
        c = carry(a2, c, t2);
        long r2 = t2 + b2;
        c += carry(t2, b2, r2);

        long t3 = a3 + c;
        c = carry(a3, c, t3);
        long r3 = t3 + b3;
        c += carry(t3, b3, r3);

        r.set(r0, r1, r2, r3);
        return c;
    }

    public static long addWord(long[] r, long[] a, long word) {
        return addWord(r, 0, a, 0, word);
    }

    public static long addWord(long[] r, int roff, long[] a, int aoff, long word) {
        checkRange(r, roff, LIMB_SIZE);
        checkRange(a, aoff, LIMB_SIZE);

        long r0 = a[aoff] + word;
        long c = carry(a[aoff], word, r0);

        long r1 = a[aoff + 1] + c;
        c = carry(a[aoff + 1], c, r1);

        long r2 = a[aoff + 2] + c;
        c = carry(a[aoff + 2], c, r2);

        long r3 = a[aoff + 3] + c;
        c = carry(a[aoff + 3], c, r3);

        r[roff] = r0;
        r[roff + 1] = r1;
        r[roff + 2] = r2;
        r[roff + 3] = r3;
        return c;
    }

    public static long sub(long[] r, long[] a, long[] b) {
        return sub(r, 0, a, 0, b, 0);
    }

    public static long sub(long[] r, int roff, long[] a, int aoff, long[] b, int boff) {
        checkRange(r, roff, LIMB_SIZE);
        checkRange(a, aoff, LIMB_SIZE);
        checkRange(b, boff, LIMB_SIZE);

        return sub(r, roff, a[aoff], a[aoff + 1], a[aoff + 2], a[aoff + 3],
                b[boff], b[boff + 1], b[boff + 2], b[boff + 3]);
    }

    public static long sub(
            long[] r,
            int roff,
            long a0,
            long a1,
            long a2,
            long a3,
            long b0,
            long b1,
            long b2,
            long b3) {
        checkRange(r, roff, LIMB_SIZE);

        long r0 = a0 - b0;
        long borrow = borrow(a0, b0);

        long t1 = a1 - borrow;
        borrow = borrow(a1, borrow);
        long r1 = t1 - b1;
        borrow += borrow(t1, b1);

        long t2 = a2 - borrow;
        borrow = borrow(a2, borrow);
        long r2 = t2 - b2;
        borrow += borrow(t2, b2);

        long t3 = a3 - borrow;
        borrow = borrow(a3, borrow);
        long r3 = t3 - b3;
        borrow += borrow(t3, b3);

        r[roff] = r0;
        r[roff + 1] = r1;
        r[roff + 2] = r2;
        r[roff + 3] = r3;
        return borrow;
    }

    public static long sub(
            Uint256 r,
            long a0,
            long a1,
            long a2,
            long a3,
            long b0,
            long b1,
            long b2,
            long b3) {
        checkValue(r);

        long r0 = a0 - b0;
        long borrow = borrow(a0, b0);

        long t1 = a1 - borrow;
        borrow = borrow(a1, borrow);
        long r1 = t1 - b1;
        borrow += borrow(t1, b1);

        long t2 = a2 - borrow;
        borrow = borrow(a2, borrow);
        long r2 = t2 - b2;
        borrow += borrow(t2, b2);

        long t3 = a3 - borrow;
        borrow = borrow(a3, borrow);
        long r3 = t3 - b3;
        borrow += borrow(t3, b3);

        r.set(r0, r1, r2, r3);
        return borrow;
    }

    public static long subWord(long[] r, long[] a, long word) {
        return subWord(r, 0, a, 0, word);
    }

    public static long subWord(long[] r, int roff, long[] a, int aoff, long word) {
        checkRange(r, roff, LIMB_SIZE);
        checkRange(a, aoff, LIMB_SIZE);

        long r0 = a[aoff] - word;
        long borrow = borrow(a[aoff], word);

        long r1 = a[aoff + 1] - borrow;
        borrow = borrow(a[aoff + 1], borrow);

        long r2 = a[aoff + 2] - borrow;
        borrow = borrow(a[aoff + 2], borrow);

        long r3 = a[aoff + 3] - borrow;
        borrow = borrow(a[aoff + 3], borrow);

        r[roff] = r0;
        r[roff + 1] = r1;
        r[roff + 2] = r2;
        r[roff + 3] = r3;
        return borrow;
    }

    public static void mul(long[] r, long[] a, long[] b) {
        mul(r, 0, a, 0, b, 0);
    }

    public static void mul(long[] r, int roff, long[] a, int aoff, long[] b, int boff) {
        checkRange(r, roff, WIDE_LIMB_SIZE);
        checkRange(a, aoff, LIMB_SIZE);
        checkRange(b, boff, LIMB_SIZE);

        mul(r, roff, a[aoff], a[aoff + 1], a[aoff + 2], a[aoff + 3],
                b[boff], b[boff + 1], b[boff + 2], b[boff + 3]);
    }

    public static void mul(
            long[] r,
            int roff,
            long a0,
            long a1,
            long a2,
            long a3,
            long b0,
            long b1,
            long b2,
            long b3) {
        checkRange(r, roff, WIDE_LIMB_SIZE);

        Arrays.fill(r, roff, roff + WIDE_LIMB_SIZE, 0);
        addProduct(r, roff, a0, b0);
        addProduct(r, roff + 1, a0, b1);
        addProduct(r, roff + 2, a0, b2);
        addProduct(r, roff + 3, a0, b3);
        addProduct(r, roff + 1, a1, b0);
        addProduct(r, roff + 2, a1, b1);
        addProduct(r, roff + 3, a1, b2);
        addProduct(r, roff + 4, a1, b3);
        addProduct(r, roff + 2, a2, b0);
        addProduct(r, roff + 3, a2, b1);
        addProduct(r, roff + 4, a2, b2);
        addProduct(r, roff + 5, a2, b3);
        addProduct(r, roff + 3, a3, b0);
        addProduct(r, roff + 4, a3, b1);
        addProduct(r, roff + 5, a3, b2);
        addProduct(r, roff + 6, a3, b3);
    }

    public static void square(long[] r, long[] a) {
        square(r, 0, a, 0);
    }

    public static void square(long[] r, int roff, long[] a, int aoff) {
        mul(r, roff, a, aoff, a, aoff);
    }

    public static void mulToExt32(long[] r, long[] a, long[] b) {
        mulToExt32(r, 0, a, 0, b, 0);
    }

    public static void mulToExt32(long[] r, int roff, long[] a, int aoff, long[] b, int boff) {
        checkRange(r, roff, WIDE_LIMB_SIZE << 1);
        checkRange(a, aoff, LIMB_SIZE);
        checkRange(b, boff, LIMB_SIZE);

        mulToExt32(r, roff,
                a[aoff], a[aoff + 1], a[aoff + 2], a[aoff + 3],
                b[boff], b[boff + 1], b[boff + 2], b[boff + 3]);
    }

    public static void mulToExt32(
            long[] r,
            int roff,
            long a0,
            long a1,
            long a2,
            long a3,
            long b0,
            long b1,
            long b2,
            long b3) {
        checkRange(r, roff, WIDE_LIMB_SIZE << 1);
        for (int i = 0; i < WIDE_LIMB_SIZE << 1; i++) {
            r[roff + i] = 0;
        }

        long y0 = b0 & 0xffffffffL;
        long y1 = b0 >>> 32;
        long y2 = b1 & 0xffffffffL;
        long y3 = b1 >>> 32;
        long y4 = b2 & 0xffffffffL;
        long y5 = b2 >>> 32;
        long y6 = b3 & 0xffffffffL;
        long y7 = b3 >>> 32;

        mulAddWord32(r, roff, a0 & 0xffffffffL, y0, y1, y2, y3, y4, y5, y6, y7);
        mulAddWord32(r, roff + 1, a0 >>> 32, y0, y1, y2, y3, y4, y5, y6, y7);
        mulAddWord32(r, roff + 2, a1 & 0xffffffffL, y0, y1, y2, y3, y4, y5, y6, y7);
        mulAddWord32(r, roff + 3, a1 >>> 32, y0, y1, y2, y3, y4, y5, y6, y7);
        mulAddWord32(r, roff + 4, a2 & 0xffffffffL, y0, y1, y2, y3, y4, y5, y6, y7);
        mulAddWord32(r, roff + 5, a2 >>> 32, y0, y1, y2, y3, y4, y5, y6, y7);
        mulAddWord32(r, roff + 6, a3 & 0xffffffffL, y0, y1, y2, y3, y4, y5, y6, y7);
        mulAddWord32(r, roff + 7, a3 >>> 32, y0, y1, y2, y3, y4, y5, y6, y7);
    }

    public static void squareToExt32(long[] r, long[] a) {
        squareToExt32(r, 0, a, 0);
    }

    public static void squareToExt32(long[] r, int roff, long[] a, int aoff) {
        checkRange(a, aoff, LIMB_SIZE);
        mulToExt32(r, roff, a, aoff, a, aoff);
    }

    public static long shiftLeft(long[] r, long[] x, int bits) {
        return shiftLeft(r, 0, x, 0, bits);
    }

    public static long shiftLeft(long[] r, int roff, long[] x, int xoff, int bits) {
        checkRange(r, roff, LIMB_SIZE);
        checkRange(x, xoff, LIMB_SIZE);
        if (bits < 0) {
            throw new GmSSLException("Invalid uint256 shift");
        }
        long x0 = x[xoff];
        long x1 = x[xoff + 1];
        long x2 = x[xoff + 2];
        long x3 = x[xoff + 3];
        if (bits == 0) {
            r[roff] = x0;
            r[roff + 1] = x1;
            r[roff + 2] = x2;
            r[roff + 3] = x3;
            return 0;
        }
        boolean zero = (x0 | x1 | x2 | x3) == 0;
        if (bits >= BIT_SIZE) {
            boolean overflow = !zero;
            clear(r, roff);
            return overflow ? 1 : 0;
        }

        long overflow = bitLength(x0, x1, x2, x3) > BIT_SIZE - bits ? 1 : 0;
        int bitShift = bits & 63;
        int wordShift = bits >>> 6;

        if (bitShift == 0) {
            switch (wordShift) {
                case 0 -> copy(r, roff, x, xoff);
                case 1 -> {
                    r[roff] = 0;
                    r[roff + 1] = x0;
                    r[roff + 2] = x1;
                    r[roff + 3] = x2;
                }
                case 2 -> {
                    r[roff] = 0;
                    r[roff + 1] = 0;
                    r[roff + 2] = x0;
                    r[roff + 3] = x1;
                }
                case 3 -> {
                    r[roff] = 0;
                    r[roff + 1] = 0;
                    r[roff + 2] = 0;
                    r[roff + 3] = x0;
                }
                default -> clear(r, roff);
            }
            return overflow;
        }

        int right = Long.SIZE - bitShift;
        switch (wordShift) {
            case 0 -> {
                r[roff] = x0 << bitShift;
                r[roff + 1] = (x1 << bitShift) | (x0 >>> right);
                r[roff + 2] = (x2 << bitShift) | (x1 >>> right);
                r[roff + 3] = (x3 << bitShift) | (x2 >>> right);
            }
            case 1 -> {
                r[roff] = 0;
                r[roff + 1] = x0 << bitShift;
                r[roff + 2] = (x1 << bitShift) | (x0 >>> right);
                r[roff + 3] = (x2 << bitShift) | (x1 >>> right);
            }
            case 2 -> {
                r[roff] = 0;
                r[roff + 1] = 0;
                r[roff + 2] = x0 << bitShift;
                r[roff + 3] = (x1 << bitShift) | (x0 >>> right);
            }
            case 3 -> {
                r[roff] = 0;
                r[roff + 1] = 0;
                r[roff + 2] = 0;
                r[roff + 3] = x0 << bitShift;
            }
            default -> clear(r, roff);
        }
        return overflow;
    }

    public static void shiftRight(long[] r, long[] x, int bits) {
        shiftRight(r, 0, x, 0, bits);
    }

    public static void shiftRight(long[] r, int roff, long[] x, int xoff, int bits) {
        checkRange(r, roff, LIMB_SIZE);
        checkRange(x, xoff, LIMB_SIZE);
        if (bits < 0) {
            throw new GmSSLException("Invalid uint256 shift");
        }
        long x0 = x[xoff];
        long x1 = x[xoff + 1];
        long x2 = x[xoff + 2];
        long x3 = x[xoff + 3];
        if (bits == 0) {
            r[roff] = x0;
            r[roff + 1] = x1;
            r[roff + 2] = x2;
            r[roff + 3] = x3;
            return;
        }
        if (bits >= BIT_SIZE) {
            clear(r, roff);
            return;
        }

        int bitShift = bits & 63;
        int wordShift = bits >>> 6;

        if (bitShift == 0) {
            switch (wordShift) {
                case 0 -> copy(r, roff, x, xoff);
                case 1 -> {
                    r[roff] = x1;
                    r[roff + 1] = x2;
                    r[roff + 2] = x3;
                    r[roff + 3] = 0;
                }
                case 2 -> {
                    r[roff] = x2;
                    r[roff + 1] = x3;
                    r[roff + 2] = 0;
                    r[roff + 3] = 0;
                }
                case 3 -> {
                    r[roff] = x3;
                    r[roff + 1] = 0;
                    r[roff + 2] = 0;
                    r[roff + 3] = 0;
                }
                default -> clear(r, roff);
            }
            return;
        }

        int left = Long.SIZE - bitShift;
        switch (wordShift) {
            case 0 -> {
                r[roff] = (x0 >>> bitShift) | (x1 << left);
                r[roff + 1] = (x1 >>> bitShift) | (x2 << left);
                r[roff + 2] = (x2 >>> bitShift) | (x3 << left);
                r[roff + 3] = x3 >>> bitShift;
            }
            case 1 -> {
                r[roff] = (x1 >>> bitShift) | (x2 << left);
                r[roff + 1] = (x2 >>> bitShift) | (x3 << left);
                r[roff + 2] = x3 >>> bitShift;
                r[roff + 3] = 0;
            }
            case 2 -> {
                r[roff] = (x2 >>> bitShift) | (x3 << left);
                r[roff + 1] = x3 >>> bitShift;
                r[roff + 2] = 0;
                r[roff + 3] = 0;
            }
            case 3 -> {
                r[roff] = x3 >>> bitShift;
                r[roff + 1] = 0;
                r[roff + 2] = 0;
                r[roff + 3] = 0;
            }
            default -> clear(r, roff);
        }
    }

    public static void copyConditional(long[] r, long[] x, long move) {
        copyConditional(r, 0, x, 0, move);
    }

    public static void copyConditional(long[] r, int roff, long[] x, int xoff, long move) {
        checkRange(r, roff, LIMB_SIZE);
        checkRange(x, xoff, LIMB_SIZE);
        long mask1 = 0 - move;
        long mask2 = ~mask1;

        r[roff] = (x[xoff] & mask1) ^ (r[roff] & mask2);
        r[roff + 1] = (x[xoff + 1] & mask1) ^ (r[roff + 1] & mask2);
        r[roff + 2] = (x[xoff + 2] & mask1) ^ (r[roff + 2] & mask2);
        r[roff + 3] = (x[xoff + 3] & mask1) ^ (r[roff + 3] & mask2);
    }

    public static void addProduct(long[] z, int offset, long a, long b) {
        addWordAt(z, offset, a * b);
        addWordAt(z, offset + 1, Math.unsignedMultiplyHigh(a, b));
    }

    public static void addWordAt(long[] z, int offset, long word) {
        addWideWord(z, offset, word);
    }

    private static void checkValue(Uint256 value) {
        if (value == null) {
            throw new GmSSLException("Null uint256 value");
        }
    }

    private static void checkRange(long[] data, int offset, int length) {
        if (data == null || offset < 0 || length < 0 || offset > data.length - length) {
            throw new GmSSLException("Invalid uint256 limb range");
        }
    }

    private static long carry(long a, long b, long sum) {
        return Long.compareUnsigned(sum, a) < 0 ? 1 : 0;
    }

    private static long borrow(long a, long b) {
        return Long.compareUnsigned(a, b) < 0 ? 1 : 0;
    }

    private static void addWideWord(long[] z, int offset, long word) {
        if (word == 0) {
            return;
        }
        if (offset < 0 || offset >= z.length) {
            throw new GmSSLException("uint512 multiplication overflow");
        }

        long old = z[offset];
        long sum = old + word;
        z[offset] = sum;

        int i = offset + 1;
        while (Long.compareUnsigned(sum, old) < 0) {
            if (i >= z.length) {
                throw new GmSSLException("uint512 multiplication overflow");
            }
            old = z[i];
            sum = old + 1;
            z[i] = sum;
            i++;
        }
    }

    private static void mulAddWord32(
            long[] z,
            int offset,
            long x,
            long y0,
            long y1,
            long y2,
            long y3,
            long y4,
            long y5,
            long y6,
            long y7) {
        long p;
        long sum;
        long carry = 0;

        p = x * y0;
        sum = z[offset] + (p & 0xffffffffL) + carry;
        z[offset] = sum & 0xffffffffL;
        carry = (p >>> 32) + (sum >>> 32);

        p = x * y1;
        sum = z[offset + 1] + (p & 0xffffffffL) + carry;
        z[offset + 1] = sum & 0xffffffffL;
        carry = (p >>> 32) + (sum >>> 32);

        p = x * y2;
        sum = z[offset + 2] + (p & 0xffffffffL) + carry;
        z[offset + 2] = sum & 0xffffffffL;
        carry = (p >>> 32) + (sum >>> 32);

        p = x * y3;
        sum = z[offset + 3] + (p & 0xffffffffL) + carry;
        z[offset + 3] = sum & 0xffffffffL;
        carry = (p >>> 32) + (sum >>> 32);

        p = x * y4;
        sum = z[offset + 4] + (p & 0xffffffffL) + carry;
        z[offset + 4] = sum & 0xffffffffL;
        carry = (p >>> 32) + (sum >>> 32);

        p = x * y5;
        sum = z[offset + 5] + (p & 0xffffffffL) + carry;
        z[offset + 5] = sum & 0xffffffffL;
        carry = (p >>> 32) + (sum >>> 32);

        p = x * y6;
        sum = z[offset + 6] + (p & 0xffffffffL) + carry;
        z[offset + 6] = sum & 0xffffffffL;
        carry = (p >>> 32) + (sum >>> 32);

        p = x * y7;
        sum = z[offset + 7] + (p & 0xffffffffL) + carry;
        z[offset + 7] = sum & 0xffffffffL;
        carry = (p >>> 32) + (sum >>> 32);

        addWord32(z, offset + 8, carry);
    }

    private static void addWord32(long[] z, int index, long value) {
        long carry = value;
        int i = index;

        while (carry != 0) {
            if (i >= z.length) {
                throw new GmSSLException("uint512 ext32 multiplication overflow");
            }

            long sum = z[i] + (carry & 0xffffffffL);
            z[i] = sum & 0xffffffffL;
            carry = (carry >>> 32) + (sum >>> 32);
            i++;
        }
    }
}
