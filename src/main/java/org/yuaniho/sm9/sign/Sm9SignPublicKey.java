package org.yuaniho.sm9.sign;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.sm9.base.Sm9Encoding;
import org.yuaniho.sm9.math.Fp12;
import org.yuaniho.sm9.math.G1Point;
import org.yuaniho.sm9.math.G2Point;
import org.yuaniho.sm9.math.Sm9Pairing;

public final class Sm9SignPublicKey {
    private final G2Point point;
    private volatile Fp12 generatorPairing;

    public Sm9SignPublicKey(G2Point point) {
        if (point == null || point.isInfinity() || !point.isOnCurve()) {
            throw new GmSSLException("Invalid SM9 sign public key");
        }
        this.point = point.toAffine();
    }

    public G2Point point() {
        return point;
    }

    public byte[] toUncompressed() {
        return Sm9Encoding.g2ToBytes(point);
    }

    Fp12 generatorPairing() {
        Fp12 value = generatorPairing;
        if (value != null) {
            return value;
        }
        synchronized (this) {
            value = generatorPairing;
            if (value == null) {
                value = Sm9Pairing.pair(point, G1Point.GENERATOR);
                generatorPairing = value;
            }
            return value;
        }
    }

    public static Sm9SignPublicKey fromUncompressed(byte[] input) {
        if (input == null || input.length != Sm9Encoding.G2_UNCOMPRESSED_SIZE) {
            throw new GmSSLException("Invalid SM9 sign public key encoding");
        }
        return new Sm9SignPublicKey(Sm9Encoding.g2FromBytes(input, 0));
    }

    @Override
    public boolean equals(Object obj) {
        return obj instanceof Sm9SignPublicKey other && point.equals(other.point);
    }

    @Override
    public int hashCode() {
        return point.hashCode();
    }

    @Override
    public String toString() {
        return "Sm9SignPublicKey[point=" + point + "]";
    }
}
