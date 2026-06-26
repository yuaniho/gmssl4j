package org.yuaniho.pkcs;

import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.GmSSLException;

public record EcPrivateKeyInfoView(
        int version,
        ByteSlice privateKey,
        ByteSlice parameters,
        ByteSlice publicKey) {
    public EcPrivateKeyInfoView {
        if (privateKey == null || privateKey.isEmpty()) {
            throw new GmSSLException("EC private key cannot be empty");
        }
        if (parameters != null && parameters.isEmpty()) {
            throw new GmSSLException("EC private key parameters cannot be empty");
        }
        if (publicKey != null && publicKey.isEmpty()) {
            throw new GmSSLException("EC public key cannot be empty");
        }
    }
}
