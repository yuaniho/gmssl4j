package org.yuaniho.sm9.sign;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.SecureRandoms;
import org.yuaniho.sm3.Sm3Digest;
import org.yuaniho.sm9.base.Sm9Hash;

import java.security.SecureRandom;

public final class Sm9SignContext {
    private final Sm9SignPrivateKey privateKey;
    private final Sm3Digest digest;

    public Sm9SignContext(Sm9SignPrivateKey privateKey) {
        if (privateKey == null) {
            throw new GmSSLException("Invalid sm9-sign-context initialization parameters");
        }
        this.privateKey = privateKey;
        this.digest = Sm9Hash.h2Digest();
    }

    public Sm9SignContext update(byte[] data, int offset, int length) {
        if (data == null) {
            throw new GmSSLException("Invalid sm9-sign-context update input");
        }

        this.digest.update(data, offset, length);
        return this;
    }

    public Sm9SignContext update(byte[] data) {
        if (data == null) {
            throw new GmSSLException("Invalid sm9-sign-context update input");
        }

        return update(data, 0, data.length);
    }

    public void reset() {
        this.digest.reset();
        this.digest.update(Sm9Hash.HASH2_PREFIX);
    }

    public Sm9Signature doFinal(SecureRandom secureRandom) {
        if (secureRandom == null) {
            throw new GmSSLException("Invalid sm9-sign-context final input");
        }

        try {
            return Sm9Signer.signH2(privateKey, digest, secureRandom);
        } finally {
            reset();
        }
    }

    public Sm9Signature doFinal() {
        return doFinal(SecureRandoms.getDefault());
    }

    public byte[] doFinalRaw(SecureRandom secureRandom) {
        return Sm9SignatureUtil.encodeRaw(doFinal(secureRandom));
    }

    public byte[] doFinalRaw() {
        return doFinalRaw(SecureRandoms.getDefault());
    }
}
