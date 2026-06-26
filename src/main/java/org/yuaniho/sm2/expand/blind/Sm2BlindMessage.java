package org.yuaniho.sm2.expand.blind;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.math.Uint256;

public final class Sm2BlindMessage {
    private final Uint256 r;

    public Sm2BlindMessage(Uint256 r) {
        if (r == null || r.isZero()) {
            throw new GmSSLException("Invalid SM2 blind message");
        }
        this.r = r.copy().clearOverflow();
    }

    public byte[] toBytes() {
        return r().toBytes();
    }

    public Uint256 r() {
        return r.copy().clearOverflow();
    }

    public Uint256 rRef() {
        return r;
    }

    public static Sm2BlindMessage fromBytes(byte[] input) {
        if (input == null || input.length != Uint256.BYTE_SIZE) {
            throw new GmSSLException("Invalid SM2 blind message encoding");
        }
        return new Sm2BlindMessage(Uint256.fromBytes(input));
    }
}
