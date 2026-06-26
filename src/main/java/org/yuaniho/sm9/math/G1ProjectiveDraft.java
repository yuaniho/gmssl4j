package org.yuaniho.sm9.math;

final class G1ProjectiveDraft {
    private Fp x;
    private Fp y;
    private Fp z;

    G1ProjectiveDraft setInfinity() {
        return set(Fp.ZERO, Fp.ONE, Fp.ZERO);
    }

    G1ProjectiveDraft set(G1Point point) {
        if (point.isInfinity()) {
            return setInfinity();
        }
        return set(point.x(), point.y(), Fp.ONE);
    }

    G1ProjectiveDraft copy() {
        return new G1ProjectiveDraft().set(x, y, z);
    }

    boolean isInfinity() {
        return z.isZero();
    }

    G1ProjectiveDraft doublePoint() {
        if (isInfinity()) {
            return this;
        }

        Fp t2 = x.square().triple();
        Fp y3 = y.doubleValue();
        Fp z3 = y3.multiply(z);
        y3 = y3.square();
        Fp t3 = y3.multiply(x);
        y3 = y3.square().half();
        Fp x3 = t2.square();
        Fp t1 = t3.doubleValue();
        x3 = x3.subtract(t1);
        t1 = t3.subtract(x3).multiply(t2);
        y3 = t1.subtract(y3);
        return set(x3, y3, z3);
    }

    G1ProjectiveDraft add(G1Point other) {
        if (other.isInfinity()) {
            return this;
        }
        if (isInfinity()) {
            return set(other.x(), other.y(), Fp.ONE);
        }

        Fp t1 = z.square();
        Fp t3 = other.x().multiply(t1);
        Fp t4 = x;
        Fp t5 = t3.add(t4);
        t3 = t3.subtract(t4);
        t1 = t1.multiply(z).multiply(other.y());
        Fp t2 = y;
        Fp t6 = t1.add(t2);
        t1 = t1.subtract(t2);

        if (t1.isZero() && t3.isZero()) {
            return doublePoint();
        }
        if (t1.isZero() && t6.isZero()) {
            return setInfinity();
        }

        t6 = t1.square();
        Fp t7 = t3.multiply(z);
        Fp t8 = t3.square();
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

    G1ProjectiveDraft addFull(G1ProjectiveDraft other) {
        if (other.isInfinity()) {
            return this;
        }
        if (isInfinity()) {
            return set(other.x, other.y, other.z);
        }

        Fp t1 = z.square();
        Fp t2 = other.z.square();
        Fp t3 = other.x.multiply(t1);
        Fp t4 = x.multiply(t2);
        Fp t5 = t3.add(t4);
        t3 = t3.subtract(t4);
        t1 = t1.multiply(z).multiply(other.y);
        t2 = t2.multiply(other.z).multiply(y);
        Fp t6 = t1.add(t2);
        t1 = t1.subtract(t2);

        if (t1.isZero() && t3.isZero()) {
            return doublePoint();
        }
        if (t1.isZero() && t6.isZero()) {
            return setInfinity();
        }

        t6 = t1.square();
        Fp t7 = t3.multiply(z).multiply(other.z);
        Fp t8 = t3.square();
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

    G1Point toAffine() {
        if (isInfinity()) {
            return G1Point.INFINITY;
        }
        if (z.equals(Fp.ONE)) {
            return new G1Point(x, y);
        }
        Fp zInv = z.inverse();
        Fp z2 = zInv.square();
        return new G1Point(x.multiply(z2), y.multiply(zInv).multiply(z2));
    }

    private G1ProjectiveDraft set(Fp x, Fp y, Fp z) {
        this.x = x;
        this.y = y;
        this.z = z;
        return this;
    }
}
