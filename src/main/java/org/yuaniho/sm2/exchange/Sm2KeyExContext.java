package org.yuaniho.sm2.exchange;

import org.yuaniho.sm2.key.Sm2PrivateKey;
import org.yuaniho.sm2.key.Sm2PublicKey;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.ec.EcPoint;
import org.yuaniho.crypto.math.Uint256;

public record Sm2KeyExContext(
        Sm2PrivateKey privateKey,
        Sm2PublicKey publicKey,
        byte[] userId,
        Uint256 ephemeralPrivateKey,
        EcPoint ephemeralPublicKey,
        boolean initiator)
{
    public Sm2KeyExContext {
        if (privateKey == null || publicKey == null || userId == null
                || ephemeralPrivateKey == null || ephemeralPublicKey == null) {
            throw new GmSSLException("Invalid SM2 key exchange context");
        }
        if (!privateKey.curve().name().equals(publicKey.curve().name())) {
            throw new GmSSLException("SM2 key exchange curve mismatch");
        }
        userId = userId.clone();
        ephemeralPrivateKey = ephemeralPrivateKey.copy().clearOverflow();
        ephemeralPublicKey = ephemeralPublicKey.copy();
    }

    @Override
    public byte[] userId() {
        return userId.clone();
    }

    public byte[] userIdRef() {
        return userId;
    }

    @Override
    public Uint256 ephemeralPrivateKey() {
        return ephemeralPrivateKey.copy().clearOverflow();
    }

    public Uint256 ephemeralPrivateKeyRef() {
        return ephemeralPrivateKey;
    }

    @Override
    public EcPoint ephemeralPublicKey() {
        return ephemeralPublicKey.copy();
    }

    public EcPoint ephemeralPublicKeyRef() {
        return ephemeralPublicKey;
    }
}
