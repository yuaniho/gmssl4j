package org.yuaniho.crypto.ec;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.math.Uint256;

public final class EcPoint {
    private final Uint256 x;
    private final Uint256 y;
    private final Uint256 z;
    private boolean infinity;

    public EcPoint() {
        this.x = Uint256.zero();
        this.y = Uint256.one();
        this.z = Uint256.zero();
        this.infinity = true;
    }

    public static EcPoint infinity() {
        return new EcPoint();
    }

    public static EcPoint affine(Uint256 x, Uint256 y) {
        return new EcPoint().setAffine(x, y);
    }

    public Uint256 x() {
        return x;
    }

    public Uint256 y() {
        return y;
    }

    public Uint256 z() {
        return z;
    }

    public boolean isInfinity() {
        return infinity;
    }

    public boolean isAffine() {
        return infinity || z.equals(Uint256.one());
    }

    public EcPoint setInfinity() {
        x.set(0, 0, 0, 0);
        y.set(1, 0, 0, 0);
        z.set(0, 0, 0, 0);
        infinity = true;
        return this;
    }

    public EcPoint clear() {
        return setInfinity();
    }

    public EcPoint setAffine(Uint256 x, Uint256 y) {
        checkCoordinate(x);
        checkCoordinate(y);

        this.x.set(x).clearOverflow();
        this.y.set(y).clearOverflow();
        this.z.set(1, 0, 0, 0);
        this.infinity = false;
        return this;
    }

    public EcPoint setJacobian(Uint256 x, Uint256 y, Uint256 z) {
        checkCoordinate(x);
        checkCoordinate(y);
        checkCoordinate(z);

        this.x.set(x).clearOverflow();
        this.y.set(y).clearOverflow();
        this.z.set(z).clearOverflow();
        this.infinity = z.isZero();
        return this;
    }

    public EcPoint set(EcPoint other) {
        if (other == null) {
            throw new GmSSLException("Null EC point");
        }

        x.set(other.x).clearOverflow();
        y.set(other.y).clearOverflow();
        z.set(other.z).clearOverflow();
        infinity = other.infinity;
        return this;
    }

    public EcPoint copy() {
        EcPoint point = new EcPoint();
        point.set(this);
        return point;
    }

    EcPoint refreshInfinity() {
        infinity = z.isZero();
        return this;
    }

    private static void checkCoordinate(Uint256 value) {
        if (value == null) {
            throw new GmSSLException("Null EC coordinate");
        }
    }
}
