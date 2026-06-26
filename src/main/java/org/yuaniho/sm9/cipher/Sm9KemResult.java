package org.yuaniho.sm9.cipher;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.sm9.math.G1Point;

public record Sm9KemResult(byte[] key, G1Point point) {
    public Sm9KemResult {
        if (key == null || key.length == 0) {
            throw new GmSSLException("Invalid SM9 KEM key");
        }
        if (point == null || point.isInfinity() || !point.isOnCurve()) {
            throw new GmSSLException("Invalid SM9 KEM point");
        }
        key = Bytes.copy(key);
    }

    @Override
    public byte[] key() {
        return Bytes.copy(key);
    }

    byte[] keyRef() {
        return key;
    }
}
