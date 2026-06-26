package org.yuaniho.sm9.cipher;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.sm3.Sm3Hmac;
import org.yuaniho.sm9.math.G1Point;

public record Sm9Ciphertext(
        G1Point c1,
        byte[] c3,
        byte[] c2) {
    public Sm9Ciphertext {
        if (c1 == null || c1.isInfinity() || !c1.isOnCurve()) {
            throw new GmSSLException("Invalid SM9 ciphertext C1");
        }
        if (c3 == null || c3.length != Sm3Hmac.MAC_SIZE) {
            throw new GmSSLException("Invalid SM9 ciphertext C3");
        }
        if (c2 == null) {
            throw new GmSSLException("Invalid SM9 ciphertext C2");
        }
        c3 = Bytes.copy(c3);
        c2 = Bytes.copy(c2);
    }

    @Override
    public byte[] c3() {
        return Bytes.copy(c3);
    }

    @Override
    public byte[] c2() {
        return Bytes.copy(c2);
    }

    byte[] c3Ref() {
        return c3;
    }

    byte[] c2Ref() {
        return c2;
    }
}
