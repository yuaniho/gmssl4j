package org.yuaniho.sm9.math;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.sm9.base.Sm9Constants;

import java.math.BigInteger;
import java.util.Objects;

public final class G2Point {
    private static final int WINDOW_BITS = 4;
    private static final int WINDOW_SIZE = 1 << WINDOW_BITS;
    private static final int FIXED_WINDOWS = (Uint256.BIT_SIZE + WINDOW_BITS - 1) / WINDOW_BITS;
    private static final ThreadLocal<G2ProjectiveDraft> PROJECTIVE_DRAFT =
            ThreadLocal.withInitial(G2ProjectiveDraft::new);

    private static final Fp ALPHA1 = Fp.fromHex(Sm9Constants.ALPHA1_HEX);
    private static final Fp ALPHA2 = Fp.fromHex(Sm9Constants.ALPHA2_HEX);

    public static final G2Point INFINITY = new G2Point(Fp2.ONE, Fp2.ONE, Fp2.ZERO);
    public static final G2Point GENERATOR = new G2Point(
            Fp2.ofHex(
                    "3722755292130b08d2aab97fd34ec120ee265948d19c17abf9b7213baf82d65b",
                    "85aef3d078640c98597b6027b441a01ff1dd2c190f5e93c454806c11d8806141"),
            Fp2.ofHex(
                    "a7cf28d519be3da65f3170153d278ff247efba98a71a08116215bba5c999a7c7",
                    "17509b092e845c1266ba0d262cbee6ed0736a96fa347c8bd856dc76b84ebeb96"),
            Fp2.ONE);
    private static volatile G2Point[][] GENERATOR_FIXED_TABLE;

    private final Fp2 x;
    private final Fp2 y;
    private final Fp2 z;

    public G2Point(Fp2 x, Fp2 y) {
        this(x, y, Fp2.ONE);
    }

    G2Point(Fp2 x, Fp2 y, Fp2 z) {
        this.x = Objects.requireNonNull(x, "Null SM9 G2 x");
        this.y = Objects.requireNonNull(y, "Null SM9 G2 y");
        this.z = Objects.requireNonNull(z, "Null SM9 G2 z");
    }

    public Fp2 x() {
        requireFinite();
        return toAffine().x;
    }

    public Fp2 y() {
        requireFinite();
        return toAffine().y;
    }

    Fp2 xProjective() {
        return x;
    }

    Fp2 yProjective() {
        return y;
    }

    Fp2 zProjective() {
        return z;
    }

    public boolean isInfinity() {
        return z.isZero();
    }

    public boolean isAffine() {
        return z.isOne();
    }

    public G2Point toAffine() {
        if (isInfinity() || isAffine()) {
            return this;
        }
        Fp2 zInv = z.inverse();
        Fp2 z2 = zInv.square();
        Fp2 ax = x.multiply(z2);
        Fp2 ay = y.multiply(zInv).multiply(z2);
        return new G2Point(ax, ay, Fp2.ONE);
    }

    public boolean isOnCurve() {
        if (isInfinity()) {
            return true;
        }
        G2Point p = toAffine();
        return p.y.square().equals(p.x.square().multiply(p.x).add(Fp2.FIVE_U));
    }

    public G2Point negate() {
        return isInfinity() ? this : new G2Point(x, y.negate(), z);
    }

    public G2Point doublePoint() {
        if (isInfinity()) {
            return this;
        }

        Fp2 t2 = x.square().triple();
        Fp2 y3 = y.doubleValue();
        Fp2 z3 = y3.multiply(z);
        y3 = y3.square();
        Fp2 t3 = y3.multiply(x);
        y3 = y3.square().half();
        Fp2 x3 = t2.square();
        Fp2 t1 = t3.doubleValue();
        x3 = x3.subtract(t1);
        t1 = t3.subtract(x3).multiply(t2);
        y3 = t1.subtract(y3);
        return new G2Point(x3, y3, z3);
    }

    public G2Point add(G2Point other) {
        other = check(other);
        if (isInfinity()) {
            return other;
        }
        if (other.isInfinity()) {
            return this;
        }
        G2Point p = toAffine();
        G2Point q = other.toAffine();
        if (p.x.equals(q.x)) {
            if (p.y.add(q.y).isZero()) {
                return INFINITY;
            }
            return p.doubleAffine();
        }

        Fp2 lambda = q.y.subtract(p.y).multiply(q.x.subtract(p.x).inverse());
        Fp2 xr = lambda.square().subtract(p.x).subtract(q.x);
        Fp2 yr = lambda.multiply(p.x.subtract(xr)).subtract(p.y);
        return new G2Point(xr, yr, Fp2.ONE);
    }

    public G2Point subtract(G2Point other) {
        return add(check(other).negate());
    }

    public G2Point addFull(G2Point other) {
        other = check(other);
        if (other.isInfinity()) {
            return this;
        }
        if (isInfinity()) {
            return other;
        }

        Fp2 t1 = z.square();
        Fp2 t2 = other.z.square();
        Fp2 t3 = other.x.multiply(t1);
        Fp2 t4 = x.multiply(t2);
        Fp2 t5 = t3.add(t4);
        t3 = t3.subtract(t4);
        t1 = t1.multiply(z).multiply(other.y);
        t2 = t2.multiply(other.z).multiply(y);
        Fp2 t6 = t1.add(t2);
        t1 = t1.subtract(t2);

        if (t1.isZero() && t3.isZero()) {
            return doublePoint();
        }
        if (t1.isZero() && t6.isZero()) {
            return INFINITY;
        }

        t6 = t1.square();
        Fp2 t7 = t3.multiply(z).multiply(other.z);
        Fp2 t8 = t3.square();
        t5 = t5.multiply(t8);
        t3 = t3.multiply(t8);
        t4 = t4.multiply(t8);
        t6 = t6.subtract(t5);
        t4 = t4.subtract(t6);
        t1 = t1.multiply(t4);
        t2 = t2.multiply(t3);
        t1 = t1.subtract(t2);

        return new G2Point(t6, t1, t7);
    }

    public G2Point multiply(BigInteger scalar) {
        if (scalar == null) {
            throw new GmSSLException("Null SM9 G2 scalar");
        }
        BigInteger k = scalar.mod(Sm9Constants.N);
        G2Point result = INFINITY;
        G2Point addend = toAffine();
        for (int i = 0; i < k.bitLength(); i++) {
            if (k.testBit(i)) {
                result = result.add(addend);
            }
            if (i + 1 < k.bitLength()) {
                addend = addend.doubleAffine();
            }
        }
        return result;
    }

    public G2Point multiply(Uint256 scalar) {
        if (scalar == null) {
            throw new GmSSLException("Null SM9 G2 scalar");
        }
        scalar = Fn.of(scalar).toUint256();
        if (scalar.isZero() || isInfinity()) {
            return INFINITY;
        }
        if (this == GENERATOR) {
            return multiplyGenerator(scalar);
        }
        G2Point[] table = precomputeWindow(toAffine());
        G2ProjectiveDraft result = PROJECTIVE_DRAFT.get().setInfinity();
        int bits = scalar.bitLength();
        int windows = (bits + WINDOW_BITS - 1) / WINDOW_BITS;
        for (int i = windows - 1; i >= 0; i--) {
            if (!result.isInfinity()) {
                for (int j = 0; j < WINDOW_BITS; j++) {
                    result = result.doublePoint();
                }
            }
            int value = windowValue(scalar, i * WINDOW_BITS, bits);
            if (value != 0) {
                result = result.addFull(table[value]);
            }
        }
        return result.toPoint();
    }

    private G2Point doubleAffine() {
        if (isInfinity()) {
            return this;
        }
        G2Point p = toAffine();
        if (p.y.isZero()) {
            return INFINITY;
        }
        Fp2 lambda = p.x.square().triple().multiply(p.y.doubleValue().inverse());
        Fp2 xr = lambda.square().subtract(p.x.doubleValue());
        Fp2 yr = lambda.multiply(p.x.subtract(xr)).subtract(p.y);
        return new G2Point(xr, yr, Fp2.ONE);
    }

    G2Point pi1() {
        return new G2Point(x.conjugate(), y.conjugate(), z.conjugate().multiply(ALPHA1));
    }

    G2Point negPi2() {
        return new G2Point(x, y.negate(), z.multiply(ALPHA2));
    }

    @Override
    public boolean equals(Object obj) {
        if (!(obj instanceof G2Point other)) {
            return false;
        }
        if (isInfinity() || other.isInfinity()) {
            return isInfinity() && other.isInfinity();
        }
        G2Point a = toAffine();
        G2Point b = other.toAffine();
        return a.x.equals(b.x) && a.y.equals(b.y);
    }

    @Override
    public int hashCode() {
        if (isInfinity()) {
            return 1;
        }
        G2Point a = toAffine();
        return 31 * a.x.hashCode() + a.y.hashCode();
    }

    @Override
    public String toString() {
        return isInfinity() ? "G2(INFINITY)" : "G2(" + x + "," + y + "," + z + ")";
    }

    private void requireFinite() {
        if (isInfinity()) {
            throw new GmSSLException("SM9 G2 point is at infinity");
        }
    }

    private static G2Point check(G2Point value) {
        return Objects.requireNonNull(value, "Null SM9 G2 point");
    }

    private static G2Point[] precomputeWindow(G2Point base) {
        G2Point[] table = new G2Point[WINDOW_SIZE];
        table[0] = INFINITY;
        table[1] = base;
        G2ProjectiveDraft point = new G2ProjectiveDraft().set(base);
        for (int i = 2; i < table.length; i++) {
            point = point.addFull(base);
            table[i] = point.toPoint();
        }
        return table;
    }

    private static G2Point multiplyGenerator(Uint256 scalar) {
        return multiplyWithFixedTable(scalar, generatorFixedTable());
    }

    private static G2Point multiplyWithFixedTable(Uint256 scalar, G2Point[][] table) {
        G2ProjectiveDraft result = PROJECTIVE_DRAFT.get().setInfinity();
        int bits = scalar.bitLength();
        int windows = (bits + WINDOW_BITS - 1) / WINDOW_BITS;
        for (int i = 0; i < windows; i++) {
            int value = windowValue(scalar, i * WINDOW_BITS, bits);
            if (value != 0) {
                result = result.addFull(table[i][value]);
            }
        }
        return result.toPoint();
    }

    private static G2Point[][] generatorFixedTable() {
        G2Point[][] table = GENERATOR_FIXED_TABLE;
        if (table != null) {
            return table;
        }
        synchronized (G2Point.class) {
            table = GENERATOR_FIXED_TABLE;
            if (table == null) {
                table = precomputeFixedWindow(GENERATOR);
                GENERATOR_FIXED_TABLE = table;
            }
            return table;
        }
    }

    private static G2Point[][] precomputeFixedWindow(G2Point generator) {
        G2Point[][] table = new G2Point[FIXED_WINDOWS][];
        G2Point base = generator;
        for (int i = 0; i < table.length; i++) {
            table[i] = precomputeWindow(base);
            for (int j = 0; j < WINDOW_BITS; j++) {
                base = base.doubleAffine();
            }
        }
        return table;
    }

    private static int windowValue(Uint256 scalar, int offset, int bits) {
        int value = 0;
        int limit = Math.min(WINDOW_BITS, bits - offset);
        for (int i = 0; i < limit; i++) {
            if (scalar.testBit(offset + i)) {
                value |= 1 << i;
            }
        }
        return value;
    }

}
