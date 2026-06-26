package org.yuaniho.sm9.exchange;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.time.LIConstantTime;

public record Sm9KeyExResult(
        byte[] key,
        byte[] confirmation,
        byte[] peerConfirmation)
{
    public Sm9KeyExResult {
        if (key == null || confirmation == null || peerConfirmation == null) {
            throw new GmSSLException("Invalid SM9 key exchange result");
        }
        key = Bytes.copy(key);
        confirmation = Bytes.copy(confirmation);
        peerConfirmation = Bytes.copy(peerConfirmation);
    }

    public boolean verifyPeerConfirmation(byte[] received) {
        return LIConstantTime.equals(peerConfirmation, received);
    }

    @Override
    public byte[] key() {
        return Bytes.copy(key);
    }

    @Override
    public byte[] confirmation() {
        return Bytes.copy(confirmation);
    }

    @Override
    public byte[] peerConfirmation() {
        return Bytes.copy(peerConfirmation);
    }
}
