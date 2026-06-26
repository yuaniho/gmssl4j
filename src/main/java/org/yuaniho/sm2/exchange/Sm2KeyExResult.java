package org.yuaniho.sm2.exchange;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.time.LIConstantTime;

public record Sm2KeyExResult(
        byte[] key,
        byte[] confirmation,
        byte[] peerConfirmation)
{
    public Sm2KeyExResult {
        if (key == null || confirmation == null || peerConfirmation == null) {
            throw new GmSSLException("Invalid SM2 key exchange result");
        }
        key = key.clone();
        confirmation = confirmation.clone();
        peerConfirmation = peerConfirmation.clone();
    }

    public boolean verifyPeerConfirmation(byte[] received) {
        return LIConstantTime.equals(peerConfirmation, received);
    }

    @Override
    public byte[] key() {
        return key.clone();
    }

    @Override
    public byte[] confirmation() {
        return confirmation.clone();
    }

    @Override
    public byte[] peerConfirmation() {
        return peerConfirmation.clone();
    }
}
