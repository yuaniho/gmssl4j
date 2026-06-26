package org.yuaniho.sm9.exchange;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.sm9.math.G1Point;
import org.yuaniho.sm9.math.G2Point;
import org.yuaniho.sm9.base.Sm9Encoding;

public record Sm9ExPrivateKey(
        G2Point point,
        G1Point publicPoint)
{
    public Sm9ExPrivateKey {
        if (point == null || point.isInfinity() || !point.isOnCurve()) {
            throw new GmSSLException("Invalid SM9 key exchange private key");
        }
        if (publicPoint == null || publicPoint.isInfinity() || !publicPoint.isOnCurve()) {
            throw new GmSSLException("Invalid SM9 key exchange private key public point");
        }
        point = point.toAffine();
    }

    public Sm9ExPublicKey publicKey() {
        return new Sm9ExPublicKey(publicPoint);
    }

    public byte[] toUncompressed() {
        return Sm9Encoding.g2ToBytes(point);
    }
}
