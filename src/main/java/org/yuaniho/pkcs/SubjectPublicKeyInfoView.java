package org.yuaniho.pkcs;

import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.GmSSLException;

public record SubjectPublicKeyInfoView(
        AlgorithmIdentifier algorithm,
        ByteSlice subjectPublicKey) {
    public SubjectPublicKeyInfoView {
        if (algorithm == null) {
            throw new GmSSLException("Subject public key algorithm cannot be null");
        }
        if (subjectPublicKey == null || subjectPublicKey.isEmpty()) {
            throw new GmSSLException("Subject public key cannot be empty");
        }
    }
}
