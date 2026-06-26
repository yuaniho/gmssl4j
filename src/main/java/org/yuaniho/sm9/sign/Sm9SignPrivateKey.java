package org.yuaniho.sm9.sign;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.sm9.base.Sm9Encoding;
import org.yuaniho.sm9.math.Fp12;
import org.yuaniho.sm9.math.G1Point;
import org.yuaniho.sm9.math.G2Point;
import org.yuaniho.sm9.math.Sm9Pairing;

public final class Sm9SignPrivateKey {
    private final G1Point point;
    private final G2Point publicPoint;
    private volatile Fp12 generatorPairing;

    public Sm9SignPrivateKey(G1Point point, G2Point publicPoint) {
        if (point == null || point.isInfinity() || !point.isOnCurve()) {
            throw new GmSSLException("Invalid SM9 sign private key");
        }
        if (publicPoint == null || publicPoint.isInfinity() || !publicPoint.isOnCurve()) {
            throw new GmSSLException("Invalid SM9 sign private key public point");
        }
        this.point = point;
        this.publicPoint = publicPoint.toAffine();
    }

    public G1Point point() {
        return point;
    }

    public G2Point publicPoint() {
        return publicPoint;
    }

    public Sm9SignPublicKey publicKey() {
        return new Sm9SignPublicKey(publicPoint);
    }

    public byte[] toUncompressed() {
        return Sm9Encoding.g1ToBytes(point);
    }

    Fp12 generatorPairing() {
        Fp12 value = generatorPairing;
        if (value != null) {
            return value;
        }
        synchronized (this) {
            value = generatorPairing;
            if (value == null) {
                value = Sm9Pairing.pair(publicPoint, G1Point.GENERATOR);
                generatorPairing = value;
            }
            return value;
        }
    }

    @Override
    public boolean equals(Object obj) {
        return obj instanceof Sm9SignPrivateKey other
                && point.equals(other.point)
                && publicPoint.equals(other.publicPoint);
    }

    @Override
    public int hashCode() {
        return 31 * point.hashCode() + publicPoint.hashCode();
    }

    @Override
    public String toString() {
        return "Sm9SignPrivateKey[point=" + point + ", publicPoint=" + publicPoint + "]";
    }
}
