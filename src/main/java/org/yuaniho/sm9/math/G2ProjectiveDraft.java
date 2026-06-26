package org.yuaniho.sm9.math;

final class G2ProjectiveDraft {
    private Fp2 x;
    private Fp2 y;
    private Fp2 z;

    G2ProjectiveDraft setInfinity() {
        return set(Fp2.ONE, Fp2.ONE, Fp2.ZERO);
    }

    G2ProjectiveDraft set(G2Point point) {
        return set(point.xProjective(), point.yProjective(), point.zProjective());
    }

    boolean isInfinity() {
        return z.isZero();
    }

    G2ProjectiveDraft doublePoint() {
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
        return set(x3, y3, z3);
    }

    G2ProjectiveDraft addFull(G2Point other) {
        if (other.isInfinity()) {
            return this;
        }
        if (isInfinity()) {
            return set(other.xProjective(), other.yProjective(), other.zProjective());
        }

        Fp2 t1 = z.square();
        Fp2 t2 = other.zProjective().square();
        Fp2 t3 = other.xProjective().multiply(t1);
        Fp2 t4 = x.multiply(t2);
        Fp2 t5 = t3.add(t4);
        t3 = t3.subtract(t4);
        t1 = t1.multiply(z).multiply(other.yProjective());
        t2 = t2.multiply(other.zProjective()).multiply(y);
        Fp2 t6 = t1.add(t2);
        t1 = t1.subtract(t2);

        if (t1.isZero() && t3.isZero()) {
            return doublePoint();
        }
        if (t1.isZero() && t6.isZero()) {
            return setInfinity();
        }

        t6 = t1.square();
        Fp2 t7 = t3.multiply(z).multiply(other.zProjective());
        Fp2 t8 = t3.square();
        t5 = t5.multiply(t8);
        t3 = t3.multiply(t8);
        t4 = t4.multiply(t8);
        t6 = t6.subtract(t5);
        t4 = t4.subtract(t6);
        t1 = t1.multiply(t4);
        t2 = t2.multiply(t3);
        t1 = t1.subtract(t2);

        return set(t6, t1, t7);
    }

    G2Point toPoint() {
        if (isInfinity()) {
            return G2Point.INFINITY;
        }
        return new G2Point(x, y, z);
    }

    private G2ProjectiveDraft set(Fp2 x, Fp2 y, Fp2 z) {
        this.x = x;
        this.y = y;
        this.z = z;
        return this;
    }
}
