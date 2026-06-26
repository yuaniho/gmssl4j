package org.yuaniho.pkcs;

import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.GmSSLException;

public record PrivateKeyInfoView(
        int version,
        AlgorithmIdentifier algorithm,
        ByteSlice privateKey) {
    public PrivateKeyInfoView {
        if (algorithm == null) {
            throw new GmSSLException("Private key algorithm cannot be null");
        }
        if (privateKey == null || privateKey.isEmpty()) {
            throw new GmSSLException("Private key cannot be empty");
        }
    }
}
