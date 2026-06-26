package org.yuaniho.sm9.math;

import org.yuaniho.core.GmSSLException;

import java.util.Objects;

public final class Fp2 {
    public static final Fp2 ZERO = new Fp2(Fp.ZERO, Fp.ZERO);
    public static final Fp2 ONE = new Fp2(Fp.ONE, Fp.ZERO);
    public static final Fp2 FIVE_U = new Fp2(Fp.ZERO, Fp.FIVE);

    private final Fp a0;
    private final Fp a1;

    public Fp2(Fp a0, Fp a1) {
        this.a0 = Objects.requireNonNull(a0, "Null SM9 fp2 c0");
        this.a1 = Objects.requireNonNull(a1, "Null SM9 fp2 c1");
    }

    public static Fp2 ofHex(String c0, String c1) {
        return new Fp2(Fp.fromHex(c0), Fp.fromHex(c1));
    }

    public Fp c0() {
        return a0;
    }

    public Fp c1() {
        return a1;
    }

    public boolean isZero() {
        return a0.isZero() && a1.isZero();
    }

    public boolean isOne() {
        return equals(ONE);
    }

    public Fp2 add(Fp2 other) {
        other = check(other);
        return new Fp2(a0.add(other.a0), a1.add(other.a1));
    }

    public Fp2 subtract(Fp2 other) {
        other = check(other);
        return new Fp2(a0.subtract(other.a0), a1.subtract(other.a1));
    }

    public Fp2 negate() {
        return new Fp2(a0.negate(), a1.negate());
    }

    public Fp2 doubleValue() {
        return add(this);
    }

    public Fp2 triple() {
        return doubleValue().add(this);
    }

    public Fp2 half() {
        return new Fp2(a0.half(), a1.half());
    }

    public Fp2 multiply(Fp2 other) {
        other = check(other);
        Fp t0 = a0.multiply(other.a0);
        Fp t1 = a1.multiply(other.a1);
        Fp c0 = t0.subtract(t1.doubleValue());
        Fp c1 = a0.add(a1).multiply(other.a0.add(other.a1)).subtract(t0).subtract(t1);
        return new Fp2(c0, c1);
    }

    public Fp2 multiply(Fp k) {
        if (k == null) {
            throw new GmSSLException("Null SM9 fp multiplier");
        }
        return new Fp2(a0.multiply(k), a1.multiply(k));
    }

    public Fp2 multiplyByU() {
        return new Fp2(a1.doubleValue().negate(), a0);
    }

    public Fp2 multiplyU(Fp2 other) {
        return multiply(other).multiplyByU();
    }

    public Fp2 square() {
        Fp r1 = a0.multiply(a1);
        Fp r0 = a0.add(a1).multiply(a0.subtract(a1.doubleValue())).add(r1);
        return new Fp2(r0, r1.doubleValue());
    }

    public Fp2 squareU() {
        Fp t0 = a0.multiply(a1);
        Fp t1 = a0.add(a1);
        Fp t2 = a0.subtract(a1).subtract(a1);
        Fp c1 = t2.multiply(t1).add(t0);
        Fp c0 = t0.doubleValue().doubleValue().negate();
        return new Fp2(c0, c1);
    }

    public Fp2 inverse() {
        if (isZero()) {
            throw new GmSSLException("Zero has no SM9 fp2 inverse");
        }
        Fp k = a0.square().add(a1.square().doubleValue()).inverse();
        return new Fp2(a0.multiply(k), a1.multiply(k).negate());
    }

    public Fp2 conjugate() {
        return new Fp2(a0, a1.negate());
    }

    @Override
    public boolean equals(Object obj) {
        return obj instanceof Fp2 other && a0.equals(other.a0) && a1.equals(other.a1);
    }

    @Override
    public int hashCode() {
        return 31 * a0.hashCode() + a1.hashCode();
    }

    @Override
    public String toString() {
        return "[" + a0 + "," + a1 + "]";
    }

    private static Fp2 check(Fp2 value) {
        return Objects.requireNonNull(value, "Null SM9 fp2 element");
    }
}
