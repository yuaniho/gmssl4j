package org.yuaniho.sm2.expand.blind;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.math.Uint256;

public final class Sm2BlindSignature {
    private final Uint256 s;

    public Sm2BlindSignature(Uint256 s) {
        if (s == null || s.isZero()) {
            throw new GmSSLException("Invalid SM2 blind signature");
        }
        this.s = s.copy().clearOverflow();
    }

    public byte[] toBytes() {
        return s().toBytes();
    }

    public Uint256 s() {
        return s.copy().clearOverflow();
    }

    public Uint256 sRef() {
        return s;
    }

    public static Sm2BlindSignature fromBytes(byte[] input) {
        if (input == null || input.length != Uint256.BYTE_SIZE) {
            throw new GmSSLException("Invalid SM2 blind signature encoding");
        }
        return new Sm2BlindSignature(Uint256.fromBytes(input));
    }
}
