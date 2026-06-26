package org.yuaniho.sm9.exchange;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.sm9.math.G1Point;

public record Sm9KeyExContext(
        Sm9ExPrivateKey privateKey,
        Sm9ExPublicKey publicKey,
        byte[] selfId,
        byte[] peerId,
        Uint256 ephemeralPrivateKey,
        G1Point ephemeralPublicKey,
        boolean initiator)
{
    public Sm9KeyExContext {
        if (privateKey == null || publicKey == null || selfId == null || peerId == null
                || ephemeralPrivateKey == null || ephemeralPublicKey == null) {
            throw new GmSSLException("Invalid SM9 key exchange context");
        }
        if (!privateKey.publicPoint().equals(publicKey.point())) {
            throw new GmSSLException("SM9 key exchange public key mismatch");
        }
        if (ephemeralPublicKey.isInfinity() || !ephemeralPublicKey.isOnCurve()) {
            throw new GmSSLException("Invalid SM9 key exchange ephemeral public key");
        }
        selfId = Bytes.copy(selfId);
        peerId = Bytes.copy(peerId);
        ephemeralPrivateKey = ephemeralPrivateKey.copy().clearOverflow();
    }

    @Override
    public byte[] selfId() {
        return Bytes.copy(selfId);
    }

    byte[] selfIdRef() {
        return selfId;
    }

    @Override
    public byte[] peerId() {
        return Bytes.copy(peerId);
    }

    byte[] peerIdRef() {
        return peerId;
    }

    @Override
    public Uint256 ephemeralPrivateKey() {
        return ephemeralPrivateKey.copy().clearOverflow();
    }

    Uint256 ephemeralPrivateKeyRef() {
        return ephemeralPrivateKey;
    }
}
