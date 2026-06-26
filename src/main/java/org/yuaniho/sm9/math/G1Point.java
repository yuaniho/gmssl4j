package org.yuaniho.sm9.math;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.sm9.base.Sm9Constants;

import java.math.BigInteger;
import java.util.Objects;

public final class G1Point {
    private static final int WINDOW_BITS = 4;
    private static final int WINDOW_SIZE = 1 << WINDOW_BITS;
    private static final int FIXED_WINDOWS = (Uint256.BIT_SIZE + WINDOW_BITS - 1) / WINDOW_BITS;
    private static final ThreadLocal<G1ProjectiveDraft> PROJECTIVE_DRAFT =
            ThreadLocal.withInitial(G1ProjectiveDraft::new);

    public static final G1Point INFINITY = new G1Point(Fp.ZERO, Fp.ONE, true);
    public static final G1Point GENERATOR = new G1Point(
            Fp.fromHex("93de051d62bf718ff5ed0704487d01d6e1e4086909dc3280e8c4e4817c66dddd"),
            Fp.fromHex("21fe8dda4f21e607631065125c395bbc1c1c00cbfa6024350c464cd70a3ea616"),
            false);
    private static volatile G1Point[][] GENERATOR_FIXED_TABLE;

    private final Fp x;
    private final Fp y;
    private final boolean infinity;

    public G1Point(Fp x, Fp y) {
        this(x, y, false);
    }

    private G1Point(Fp x, Fp y, boolean infinity) {
        this.x = Objects.requireNonNull(x, "Null SM9 G1 x");
        this.y = Objects.requireNonNull(y, "Null SM9 G1 y");
        this.infinity = infinity;
    }

    public Fp x() {
        requireFinite();
        return x;
    }

    public Fp y() {
        requireFinite();
        return y;
    }

    public boolean isInfinity() {
        return infinity;
    }

    public boolean isOnCurve() {
        if (infinity) {
            return true;
        }
        return y.square().equals(x.square().multiply(x).add(Fp.FIVE));
    }

    public G1Point negate() {
        return infinity ? this : new G1Point(x, y.negate(), false);
    }

    public G1Point add(G1Point other) {
        other = check(other);
        if (infinity) {
            return other;
        }
        if (other.infinity) {
            return this;
        }
        if (x.equals(other.x)) {
            if (y.add(other.y).isZero()) {
                return INFINITY;
            }
            return doublePoint();
        }

        Fp lambda = other.y.subtract(y).multiply(other.x.subtract(x).inverse());
        Fp xr = lambda.square().subtract(x).subtract(other.x);
        Fp yr = lambda.multiply(x.subtract(xr)).subtract(y);
        return new G1Point(xr, yr);
    }

    public G1Point subtract(G1Point other) {
        return add(check(other).negate());
    }

    public G1Point doublePoint() {
        if (infinity || y.isZero()) {
            return INFINITY;
        }
        Fp lambda = x.square().multiply(Fp.THREE).multiply(y.doubleValue().inverse());
        Fp xr = lambda.square().subtract(x.doubleValue());
        Fp yr = lambda.multiply(x.subtract(xr)).subtract(y);
        return new G1Point(xr, yr);
    }

    public G1Point multiply(BigInteger scalar) {
        if (scalar == null) {
            throw new GmSSLException("Null SM9 G1 scalar");
        }
        BigInteger k = scalar.mod(Sm9Constants.N);
        G1Point result = INFINITY;
        G1Point addend = this;
        while (k.signum() != 0) {
            if (k.testBit(0)) {
                result = result.add(addend);
            }
            k = k.shiftRight(1);
            if (k.signum() != 0) {
                addend = addend.doublePoint();
            }
        }
        return result;
    }

    public G1Point multiply(Uint256 scalar) {
        if (scalar == null) {
            throw new GmSSLException("Null SM9 G1 scalar");
        }
        scalar = Fn.of(scalar).toUint256();
        if (scalar.isZero() || infinity) {
            return INFINITY;
        }
        if (this == GENERATOR) {
            return multiplyGenerator(scalar);
        }
        G1ProjectiveDraft[] table = precomputeProjectiveWindow(this);
        G1ProjectiveDraft result = PROJECTIVE_DRAFT.get().setInfinity();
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
        return result.toAffine();
    }

    @Override
    public boolean equals(Object obj) {
        return obj instanceof G1Point other
                && infinity == other.infinity
                && (infinity || (x.equals(other.x) && y.equals(other.y)));
    }

    @Override
    public int hashCode() {
        return infinity ? 1 : 31 * x.hashCode() + y.hashCode();
    }

    @Override
    public String toString() {
        return infinity ? "G1(INFINITY)" : "G1(" + x + "," + y + ")";
    }

    private void requireFinite() {
        if (infinity) {
            throw new GmSSLException("SM9 G1 point is at infinity");
        }
    }

    private static G1Point check(G1Point value) {
        return Objects.requireNonNull(value, "Null SM9 G1 point");
    }

    private static G1Point[] precomputeWindow(G1Point base) {
        G1Point[] table = new G1Point[WINDOW_SIZE];
        table[0] = INFINITY;
        table[1] = base;
        for (int i = 2; i < table.length; i++) {
            table[i] = table[i - 1].add(base);
        }
        return table;
    }

    private static G1ProjectiveDraft[] precomputeProjectiveWindow(G1Point base) {
        G1ProjectiveDraft[] table = new G1ProjectiveDraft[WINDOW_SIZE];
        table[0] = new G1ProjectiveDraft().setInfinity();
        G1ProjectiveDraft point = new G1ProjectiveDraft().set(base);
        table[1] = point.copy();
        for (int i = 2; i < table.length; i++) {
            point = point.add(base);
            table[i] = point.copy();
        }
        return table;
    }

    private static G1Point multiplyGenerator(Uint256 scalar) {
        return multiplyWithFixedTable(scalar, generatorFixedTable());
    }

    private static G1Point multiplyWithFixedTable(Uint256 scalar, G1Point[][] table) {
        G1ProjectiveDraft result = PROJECTIVE_DRAFT.get().setInfinity();
        int bits = scalar.bitLength();
        int windows = (bits + WINDOW_BITS - 1) / WINDOW_BITS;
        for (int i = 0; i < windows; i++) {
            int value = windowValue(scalar, i * WINDOW_BITS, bits);
            if (value != 0) {
                result = result.add(table[i][value]);
            }
        }
        return result.toAffine();
    }

    private static G1Point[][] generatorFixedTable() {
        G1Point[][] table = GENERATOR_FIXED_TABLE;
        if (table != null) {
            return table;
        }
        synchronized (G1Point.class) {
            table = GENERATOR_FIXED_TABLE;
            if (table == null) {
                table = precomputeFixedWindow(GENERATOR);
                GENERATOR_FIXED_TABLE = table;
            }
            return table;
        }
    }

    private static G1Point[][] precomputeFixedWindow(G1Point generator) {
        G1Point[][] table = new G1Point[FIXED_WINDOWS][];
        G1Point base = generator;
        for (int i = 0; i < table.length; i++) {
            table[i] = precomputeWindow(base);
            for (int j = 0; j < WINDOW_BITS; j++) {
                base = base.doublePoint();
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
