package org.yuaniho.sm9.cipher;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.sm9.math.G1Point;
import org.yuaniho.sm9.math.G2Point;
import org.yuaniho.sm9.math.Fp12;
import org.yuaniho.sm9.math.Sm9Pairing;
import org.yuaniho.sm9.base.Sm9Encoding;

public final class Sm9EncPublicKey {
    private final G1Point point;
    private volatile Fp12 generatorPairing;

    public Sm9EncPublicKey(G1Point point) {
        if (point == null || point.isInfinity() || !point.isOnCurve()) {
            throw new GmSSLException("Invalid SM9 encryption public key");
        }
        this.point = point;
    }

    public G1Point point() {
        return point;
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
                value = Sm9Pairing.pair(G2Point.GENERATOR, point);
                generatorPairing = value;
            }
            return value;
        }
    }

    public static Sm9EncPublicKey fromUncompressed(byte[] input) {
        if (input == null || input.length != Sm9Encoding.G1_UNCOMPRESSED_SIZE) {
            throw new GmSSLException("Invalid SM9 encryption public key encoding");
        }
        return new Sm9EncPublicKey(Sm9Encoding.g1FromBytes(input, 0));
    }

    @Override
    public boolean equals(Object obj) {
        return obj instanceof Sm9EncPublicKey other && point.equals(other.point);
    }

    @Override
    public int hashCode() {
        return point.hashCode();
    }

    @Override
    public String toString() {
        return "Sm9EncPublicKey[point=" + point + "]";
    }
}
