package org.yuaniho.sm9.math;

import org.yuaniho.core.GmSSLException;

import java.util.Objects;

public final class Fp4 {
    public static final Fp4 ZERO = new Fp4(Fp2.ZERO, Fp2.ZERO);
    public static final Fp4 ONE = new Fp4(Fp2.ONE, Fp2.ZERO);

    private final Fp2 a0;
    private final Fp2 a1;

    public Fp4(Fp2 a0, Fp2 a1) {
        this.a0 = Objects.requireNonNull(a0, "Null SM9 fp4 c0");
        this.a1 = Objects.requireNonNull(a1, "Null SM9 fp4 c1");
    }

    public Fp2 c0() {
        return a0;
    }

    public Fp2 c1() {
        return a1;
    }

    public boolean isZero() {
        return a0.isZero() && a1.isZero();
    }

    public Fp4 add(Fp4 other) {
        other = check(other);
        return new Fp4(a0.add(other.a0), a1.add(other.a1));
    }

    public Fp4 subtract(Fp4 other) {
        other = check(other);
        return new Fp4(a0.subtract(other.a0), a1.subtract(other.a1));
    }

    public Fp4 negate() {
        return new Fp4(a0.negate(), a1.negate());
    }

    public Fp4 doubleValue() {
        return add(this);
    }

    public Fp4 half() {
        return new Fp4(a0.half(), a1.half());
    }

    public Fp4 multiply(Fp4 other) {
        other = check(other);
        Fp2 m0 = a0.multiply(other.a0);
        Fp2 m1 = a1.multiply(other.a1);
        Fp2 c1 = a0.add(a1).multiply(other.a0.add(other.a1)).subtract(m0).subtract(m1);
        Fp2 c0 = m0.add(m1.multiplyByU());
        return new Fp4(c0, c1);
    }

    public Fp4 multiply(Fp k) {
        if (k == null) {
            throw new GmSSLException("Null SM9 fp multiplier");
        }
        return new Fp4(a0.multiply(k), a1.multiply(k));
    }

    public Fp4 multiply(Fp2 k) {
        if (k == null) {
            throw new GmSSLException("Null SM9 fp2 multiplier");
        }
        return new Fp4(a0.multiply(k), a1.multiply(k));
    }

    public Fp4 multiplyByV() {
        return new Fp4(a1.multiplyByU(), a0);
    }

    public Fp4 multiplyV(Fp4 other) {
        return multiply(other).multiplyByV();
    }

    public Fp4 square() {
        Fp2 c1 = a0.add(a1).square();
        Fp2 c0 = a0.square();
        Fp2 t = a1.square();
        c1 = c1.subtract(c0).subtract(t);
        c0 = c0.add(t.multiplyByU());
        return new Fp4(c0, c1);
    }

    public Fp4 squareV() {
        Fp2 t = a0.multiplyU(a1);
        Fp2 c0 = t.doubleValue();
        Fp2 c1 = a0.square().add(a1.squareU());
        return new Fp4(c0, c1);
    }

    public Fp4 inverse() {
        if (isZero()) {
            throw new GmSSLException("Zero has no SM9 fp4 inverse");
        }
        Fp2 denominator = a0.square().subtract(a1.square().multiplyByU()).inverse();
        return new Fp4(a0.multiply(denominator), a1.multiply(denominator).negate());
    }

    public Fp4 conjugate() {
        return new Fp4(a0, a1.negate());
    }

    @Override
    public boolean equals(Object obj) {
        return obj instanceof Fp4 other && a0.equals(other.a0) && a1.equals(other.a1);
    }

    @Override
    public int hashCode() {
        return 31 * a0.hashCode() + a1.hashCode();
    }

    @Override
    public String toString() {
        return "[" + a0 + "," + a1 + "]";
    }

    private static Fp4 check(Fp4 value) {
        return Objects.requireNonNull(value, "Null SM9 fp4 element");
    }
}
