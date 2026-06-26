package org.yuaniho.sm2.expand.blind;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.math.Uint256;

public final class Sm2BlindCommitment {
    private final byte[] commitment;
    private final Uint256 nonce;

    Sm2BlindCommitment(byte[] commitment, Uint256 nonce) {
        if (commitment == null || nonce == null || nonce.isZero()) {
            throw new GmSSLException("Invalid SM2 blind commitment");
        }
        this.commitment = Bytes.copy(commitment);
        this.nonce = nonce.copy().clearOverflow();
    }

    public byte[] commitment() {
        return Bytes.copy(commitment);
    }

    public byte[] commitmentRef() {
        return commitment;
    }

    public Uint256 nonce() {
        return nonce.copy().clearOverflow();
    }

    public Uint256 nonceRef() {
        return nonce;
    }
}
