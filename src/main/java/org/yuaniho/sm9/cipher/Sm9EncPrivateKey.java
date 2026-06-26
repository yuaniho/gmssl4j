package org.yuaniho.sm9.cipher;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.sm9.math.G1Point;
import org.yuaniho.sm9.math.G2Point;
import org.yuaniho.sm9.base.Sm9Encoding;

public record Sm9EncPrivateKey(
        G2Point point,
        G1Point publicPoint) {
    public Sm9EncPrivateKey {
        if (point == null || point.isInfinity() || !point.isOnCurve()) {
            throw new GmSSLException("Invalid SM9 encryption private key");
        }
        if (publicPoint == null || publicPoint.isInfinity() || !publicPoint.isOnCurve()) {
            throw new GmSSLException("Invalid SM9 encryption private key public point");
        }
        point = point.toAffine();
    }

    public Sm9EncPublicKey publicKey() {
        return new Sm9EncPublicKey(publicPoint);
    }

    public byte[] toUncompressed() {
        return Sm9Encoding.g2ToBytes(point);
    }
}
