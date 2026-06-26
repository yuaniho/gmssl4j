package org.yuaniho.sm9.math;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.sm9.base.Sm9Constants;

import java.math.BigInteger;
import java.util.Objects;

public final class Fp12 {
    private static final int FIXED_POW_WINDOW_BITS = 5;
    private static final int FIXED_POW_WINDOW_SIZE = 1 << FIXED_POW_WINDOW_BITS;
    private static final int FIXED_POW_WINDOWS = (Uint256.BIT_SIZE + FIXED_POW_WINDOW_BITS - 1) / FIXED_POW_WINDOW_BITS;
    private static final int FIXED_POW_CACHE_SIZE = 8;
    private static final int FIXED_POW_MIN_EXP_BITS = 192;
    private static final int FIXED_POW_BUILD_HITS = 2;
    private static final Object FIXED_POW_CACHE_LOCK = new Object();
    private static final Fp12[] FIXED_POW_KEYS = new Fp12[FIXED_POW_CACHE_SIZE];
    private static final Fp12[][][] FIXED_POW_TABLES = new Fp12[FIXED_POW_CACHE_SIZE][][];
    private static final int[] FIXED_POW_HITS = new int[FIXED_POW_CACHE_SIZE];
    private static final ThreadLocal<Fp12PowDraft> POW_DRAFT = ThreadLocal.withInitial(Fp12PowDraft::new);
    private static final Fp BETA = Fp.fromHex(
            "6c648de5dc0a3f2cf55acc93ee0baf159f9d411806dc5177f5b21fd3da24d011");
    private static final Fp ALPHA1 = Fp.fromHex(Sm9Constants.ALPHA1_HEX);
    private static final Fp ALPHA2 = Fp.fromHex(Sm9Constants.ALPHA2_HEX);
    private static final Fp ALPHA3 = BETA;
    private static final Fp ALPHA4 = Fp.fromHex(
            "f300000002a3a6f2780272354f8b78f4d5fc11967be65333");
    private static final Fp ALPHA5 = Fp.fromHex(
            "2d40a38cf6983351711e5f99520347cc57d778a9f8ff4c8a4c949c7fa2a96686");

    public static final Fp12 ZERO = new Fp12(Fp4.ZERO, Fp4.ZERO, Fp4.ZERO);
    public static final Fp12 ONE = new Fp12(Fp4.ONE, Fp4.ZERO, Fp4.ZERO);

    private final Fp4 a0;
    private final Fp4 a1;
    private final Fp4 a2;

    public Fp12(Fp4 a0, Fp4 a1, Fp4 a2) {
        this.a0 = Objects.requireNonNull(a0, "Null SM9 fp12 c0");
        this.a1 = Objects.requireNonNull(a1, "Null SM9 fp12 c1");
        this.a2 = Objects.requireNonNull(a2, "Null SM9 fp12 c2");
    }

    static Fp12 line(Fp2[] lw) {
        if (lw == null || lw.length != 3) {
            throw new GmSSLException("Invalid SM9 line coefficients");
        }
        return new Fp12(new Fp4(lw[0], lw[2]), Fp4.ZERO, new Fp4(lw[1], Fp2.ZERO));
    }

    Fp12 multiplyLine(Fp2[] lw) {
        if (lw == null || lw.length != 3) {
            throw new GmSSLException("Invalid SM9 line coefficients");
        }
        return multiplyLine(lw[0], lw[1], lw[2]);
    }

    Fp12 multiplyLine(Fp2 lw0, Fp2 lw1, Fp2 lw2) {
        if (lw0 == null || lw1 == null || lw2 == null) {
            throw new GmSSLException("Invalid SM9 line coefficients");
        }

        Fp2 lw02 = lw0.add(lw2);
        Fp4 r0 = multiplyLineBase(a0, lw0, lw2, lw02);
        Fp4 r1 = multiplyLineBase(a1, lw0, lw2, lw02);
        Fp4 r2 = multiplyLineBase(a2, lw0, lw2, lw02);

        Fp2 r0c0 = r0.c0().add(a1.c1().multiplyU(lw1));
        Fp2 r0c1 = r0.c1().add(a1.c0().multiply(lw1));
        Fp2 r1c0 = r1.c0().add(a2.c1().multiplyU(lw1));
        Fp2 r1c1 = r1.c1().add(a2.c0().multiply(lw1));
        Fp2 r2c0 = r2.c0().add(a0.c0().multiply(lw1));
        Fp2 r2c1 = r2.c1().add(a0.c1().multiply(lw1));

        return new Fp12(
                new Fp4(r0c0, r0c1),
                new Fp4(r1c0, r1c1),
                new Fp4(r2c0, r2c1));
    }

    private static Fp4 multiplyLineBase(Fp4 value, Fp2 lw0, Fp2 lw2, Fp2 lw02) {
        Fp2 m0 = value.c0().multiply(lw0);
        Fp2 m1 = value.c1().multiply(lw2);
        Fp2 c0 = m0.add(m1.multiplyByU());
        Fp2 c1 = value.c0().add(value.c1()).multiply(lw02).subtract(m0).subtract(m1);
        return new Fp4(c0, c1);
    }

    public Fp4 c0() {
        return a0;
    }

    public Fp4 c1() {
        return a1;
    }

    public Fp4 c2() {
        return a2;
    }

    public boolean isZero() {
        return a0.isZero() && a1.isZero() && a2.isZero();
    }

    public Fp12 add(Fp12 other) {
        other = check(other);
        return new Fp12(a0.add(other.a0), a1.add(other.a1), a2.add(other.a2));
    }

    public Fp12 subtract(Fp12 other) {
        other = check(other);
        return new Fp12(a0.subtract(other.a0), a1.subtract(other.a1), a2.subtract(other.a2));
    }

    public Fp12 negate() {
        return new Fp12(a0.negate(), a1.negate(), a2.negate());
    }

    public Fp12 multiply(Fp12 other) {
        other = check(other);

        Fp4 m0 = a0.multiply(other.a0);
        Fp4 m1 = a1.multiply(other.a1);
        Fp4 m2 = a2.multiply(other.a2);

        Fp4 t = a1.add(a2).multiply(other.a1.add(other.a2)).subtract(m1).subtract(m2).multiplyByV();
        Fp4 r0 = t.add(m0);

        t = a0.add(a2).multiply(other.a0.add(other.a2)).subtract(m0).subtract(m2);
        Fp4 r2 = t.add(m1);

        t = a0.add(a1).multiply(other.a0.add(other.a1)).subtract(m0).subtract(m1);
        Fp4 r1 = t.add(m2.multiplyByV());

        return new Fp12(r0, r1, r2);
    }

    public Fp12 square() {
        Fp4 h0 = a0.square();
        Fp4 h1 = a2.square();
        Fp4 s0 = a2.add(a0);

        Fp4 t = s0.subtract(a1);
        Fp4 s1 = t.square();

        t = s0.add(a1);
        s0 = t.square();

        Fp4 s2 = a1.multiply(a2).doubleValue();

        Fp4 s3 = s0.add(s1).half();
        t = s3.subtract(h1);
        Fp4 h2 = t.subtract(h0);

        h1 = h1.multiplyByV().add(s0).subtract(s2).subtract(s3);
        h0 = h0.add(s2.multiplyByV());

        return new Fp12(h0, h1, h2);
    }

    Fp12 pow9() {
        return square().square().square().multiply(this);
    }

    public Fp12 inverse() {
        if (isZero()) {
            throw new GmSSLException("Zero has no SM9 fp12 inverse");
        }
        if (a2.isZero()) {
            Fp4 k = a0.square().multiply(a0).add(a1.squareV().multiply(a1)).inverse();
            Fp4 r2 = a1.square().multiply(k);
            Fp4 r1 = a0.multiply(a1).multiply(k).negate();
            Fp4 r0 = a0.square().multiply(k);
            return new Fp12(r0, r1, r2);
        }

        Fp4 t0 = a1.square().subtract(a0.multiply(a2));
        Fp4 t1 = a0.multiply(a1).subtract(a2.squareV());
        Fp4 t2 = a0.square().subtract(a1.multiplyV(a2));
        Fp4 t3 = t1.square().subtract(t0.multiply(t2)).inverse().multiply(a2);

        return new Fp12(t2.multiply(t3), t1.multiply(t3).negate(), t0.multiply(t3));
    }

    Fp12 frobenius() {
        Fp4 r0 = new Fp4(
                a0.c0().conjugate(),
                a0.c1().conjugate().multiply(ALPHA3));
        Fp4 r1 = new Fp4(
                a1.c0().conjugate().multiply(ALPHA1),
                a1.c1().conjugate().multiply(ALPHA4));
        Fp4 r2 = new Fp4(
                a2.c0().conjugate().multiply(ALPHA2),
                a2.c1().conjugate().multiply(ALPHA5));
        return new Fp12(r0, r1, r2);
    }

    Fp12 frobenius2() {
        return new Fp12(
                a0.conjugate(),
                a1.conjugate().multiply(ALPHA2),
                a2.conjugate().multiply(ALPHA4));
    }

    Fp12 frobenius3() {
        Fp4 r0 = new Fp4(
                a0.c0().conjugate(),
                a0.c1().conjugate().multiply(BETA).negate());
        Fp4 r1 = new Fp4(
                a1.c0().conjugate().multiply(BETA),
                a1.c1().conjugate());
        Fp4 r2 = new Fp4(
                a2.c0().conjugate().negate(),
                a2.c1().conjugate().multiply(BETA));
        return new Fp12(r0, r1, r2);
    }

    Fp12 frobenius6() {
        return new Fp12(
                a0.conjugate(),
                a1.conjugate().negate(),
                a2.conjugate());
    }

    public Fp12 pow(BigInteger exponent) {
        if (exponent == null || exponent.signum() < 0) {
            throw new GmSSLException("Invalid SM9 fp12 exponent");
        }
        return POW_DRAFT.get().pow(this, exponent);
    }

    public Fp12 pow(Uint256 exponent) {
        if (exponent == null) {
            throw new GmSSLException("Invalid SM9 fp12 exponent");
        }
        if (exponent.isZero()) {
            return ONE;
        }
        if (exponent.bitLength() <= 80) {
            return powBinary(exponent);
        }

        Fp12[][] table = fixedPowTable(exponent, this);
        if (table == null) {
            return POW_DRAFT.get().pow(this, exponent);
        }
        return powWithFixedTable(exponent, table);
    }

    Fp12 powSlidingWindow(Uint256 exponent, int windowBits) {
        if (exponent == null || windowBits < 2 || windowBits > 6) {
            throw new GmSSLException("Invalid SM9 fp12 sliding-window exponent input");
        }
        if (exponent.isZero()) {
            return ONE;
        }

        Fp12[] oddPowers = oddPowerTable(windowBits);
        Fp12 result = null;
        int i = exponent.bitLength() - 1;
        while (i >= 0) {
            if (!exponent.testBit(i)) {
                if (result != null) {
                    result = result.square();
                }
                i--;
                continue;
            }

            int low = Math.max(i - windowBits + 1, 0);
            while (!exponent.testBit(low)) {
                low++;
            }

            int value = 0;
            for (int bit = i; bit >= low; bit--) {
                value = (value << 1) | (exponent.testBit(bit) ? 1 : 0);
            }

            if (result == null) {
                result = oddPowers[value >>> 1];
            } else {
                for (int j = 0; j <= i - low; j++) {
                    result = result.square();
                }
                result = result.multiply(oddPowers[value >>> 1]);
            }
            i = low - 1;
        }
        return result == null ? ONE : result;
    }

    private Fp12 powBinary(Uint256 exponent) {
        Fp12 result = ONE;
        Fp12 base = this;
        int bits = exponent.bitLength();
        for (int i = 0; i < bits; i++) {
            if (exponent.testBit(i)) {
                result = result.multiply(base);
            }
            if (i + 1 < bits) {
                base = base.square();
            }
        }
        return result;
    }

    private Fp12[] oddPowerTable(int windowBits) {
        Fp12[] table = new Fp12[1 << (windowBits - 1)];
        table[0] = this;
        if (table.length == 1) {
            return table;
        }

        Fp12 squared = square();
        for (int i = 1; i < table.length; i++) {
            table[i] = table[i - 1].multiply(squared);
        }
        return table;
    }

    private Fp12 powWithFixedTable(Uint256 exponent, Fp12[][] table) {
        Fp12 result = ONE;
        int bits = exponent.bitLength();
        int windows = (bits + FIXED_POW_WINDOW_BITS - 1) / FIXED_POW_WINDOW_BITS;
        for (int i = 0; i < windows; i++) {
            int value = fixedWindowValue(exponent, i * FIXED_POW_WINDOW_BITS, bits);
            if (value != 0) {
                result = result.multiply(table[i][value]);
            }
        }
        return result;
    }

    @Override
    public boolean equals(Object obj) {
        return obj instanceof Fp12 other
                && a0.equals(other.a0)
                && a1.equals(other.a1)
                && a2.equals(other.a2);
    }

    @Override
    public int hashCode() {
        int result = a0.hashCode();
        result = 31 * result + a1.hashCode();
        result = 31 * result + a2.hashCode();
        return result;
    }

    @Override
    public String toString() {
        return "[" + a0 + "," + a1 + "," + a2 + "]";
    }

    private static Fp12 check(Fp12 value) {
        return Objects.requireNonNull(value, "Null SM9 fp12 element");
    }

    private static Fp12[][] fixedPowTable(Uint256 exponent, Fp12 base) {
        if (exponent.bitLength() < FIXED_POW_MIN_EXP_BITS) {
            return null;
        }

        boolean build = false;
        synchronized (FIXED_POW_CACHE_LOCK) {
            for (int i = 0; i < FIXED_POW_KEYS.length; i++) {
                Fp12 key = FIXED_POW_KEYS[i];
                if (key == null) {
                    break;
                }
                if (key == base || key.equals(base)) {
                    Fp12[][] table = FIXED_POW_TABLES[i];
                    if (table != null) {
                        moveFixedPowEntryToFront(i);
                        return table;
                    }
                    FIXED_POW_HITS[i]++;
                    build = FIXED_POW_HITS[i] >= FIXED_POW_BUILD_HITS;
                    break;
                }
            }
            if (!build && !containsFixedPowKey(base)) {
                insertFixedPowEntry(base, null, 1);
            }
        }

        if (!build) {
            return null;
        }

        Fp12[][] table = precomputeFixedPow(base);
        synchronized (FIXED_POW_CACHE_LOCK) {
            for (int i = 0; i < FIXED_POW_KEYS.length; i++) {
                Fp12 key = FIXED_POW_KEYS[i];
                if (key == null) {
                    break;
                }
                if (key == base || key.equals(base)) {
                    Fp12[][] cached = FIXED_POW_TABLES[i];
                    if (cached != null) {
                        moveFixedPowEntryToFront(i);
                        return cached;
                    }
                    FIXED_POW_TABLES[i] = table;
                    moveFixedPowEntryToFront(i);
                    return table;
                }
            }

            insertFixedPowEntry(base, table, FIXED_POW_BUILD_HITS);
            return table;
        }
    }

    private static boolean containsFixedPowKey(Fp12 base) {
        for (Fp12 key : FIXED_POW_KEYS) {
            if (key == null) {
                return false;
            }
            if (key == base || key.equals(base)) {
                return true;
            }
        }
        return false;
    }

    private static void insertFixedPowEntry(Fp12 base, Fp12[][] table, int hits) {
        for (int i = FIXED_POW_KEYS.length - 1; i > 0; i--) {
            FIXED_POW_KEYS[i] = FIXED_POW_KEYS[i - 1];
            FIXED_POW_TABLES[i] = FIXED_POW_TABLES[i - 1];
            FIXED_POW_HITS[i] = FIXED_POW_HITS[i - 1];
        }
        FIXED_POW_KEYS[0] = base;
        FIXED_POW_TABLES[0] = table;
        FIXED_POW_HITS[0] = hits;
    }

    private static void moveFixedPowEntryToFront(int index) {
        if (index == 0) {
            return;
        }
        Fp12 key = FIXED_POW_KEYS[index];
        Fp12[][] table = FIXED_POW_TABLES[index];
        int hits = FIXED_POW_HITS[index];
        for (int i = index; i > 0; i--) {
            FIXED_POW_KEYS[i] = FIXED_POW_KEYS[i - 1];
            FIXED_POW_TABLES[i] = FIXED_POW_TABLES[i - 1];
            FIXED_POW_HITS[i] = FIXED_POW_HITS[i - 1];
        }
        FIXED_POW_KEYS[0] = key;
        FIXED_POW_TABLES[0] = table;
        FIXED_POW_HITS[0] = hits;
    }

    private static Fp12[][] precomputeFixedPow(Fp12 base) {
        Fp12[][] table = new Fp12[FIXED_POW_WINDOWS][FIXED_POW_WINDOW_SIZE];
        Fp12 power = base;
        for (int i = 0; i < table.length; i++) {
            table[i][0] = ONE;
            table[i][1] = power;
            for (int j = 2; j < table[i].length; j++) {
                table[i][j] = table[i][j - 1].multiply(power);
            }
            for (int j = 0; j < FIXED_POW_WINDOW_BITS; j++) {
                power = power.square();
            }
        }
        return table;
    }

    private static int fixedWindowValue(Uint256 exponent, int offset, int bits) {
        int value = 0;
        int limit = Math.min(FIXED_POW_WINDOW_BITS, bits - offset);
        for (int i = 0; i < limit; i++) {
            if (exponent.testBit(offset + i)) {
                value |= 1 << i;
            }
        }
        return value;
    }

}
