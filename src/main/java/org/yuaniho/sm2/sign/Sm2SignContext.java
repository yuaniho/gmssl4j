package org.yuaniho.sm2.sign;


import org.yuaniho.sm2.key.Sm2PrivateKey;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.SecureRandoms;
import org.yuaniho.sm3.Sm3Digest;

import java.security.SecureRandom;

public final class Sm2SignContext {
    private final Sm2PrivateKey privateKey;
    private final byte[] za;
    private final Sm3Digest digest;

    public Sm2SignContext(Sm2PrivateKey privateKey) {
        this(privateKey, Sm2ZA.defaultUserId());
    }

    public Sm2SignContext(Sm2PrivateKey privateKey, byte[] userId) {
        if (privateKey == null || userId == null) {
            throw new GmSSLException("Invalid sm2-sign-context initialization parameters");
        }

        this.privateKey = privateKey;
        this.za = Sm2Signer.computeZa(privateKey, userId);
        this.digest = new Sm3Digest();
        this.digest.update(za);
    }

    public Sm2SignContext update(byte[] data, int offset, int length) {
        if (data == null) {
            throw new GmSSLException("Invalid sm2-sign-context update input");
        }

        this.digest.update(data, offset, length);
        return this;
    }

    public Sm2SignContext update(byte[] data) {
        if (data == null) {
            throw new GmSSLException("Invalid sm2-sign-context update input");
        }

        return update(data, 0, data.length);
    }

    public void reset() {
        this.digest.reset();
        this.digest.update(za);
    }

    public Sm2Signature doFinal(SecureRandom secureRandom) {
        if (secureRandom == null) {
            throw new GmSSLException("Invalid sm2-sign-context final input");
        }

        byte[] e = this.digest.doFinal();
        try {
            return Sm2Signer.signDigest(privateKey, e, secureRandom);
        } finally {
            Bytes.clear(e);
            reset();
        }
    }

    public Sm2Signature doFinal() {
        return doFinal(SecureRandoms.getDefault());
    }

    public byte[] doFinalDer(SecureRandom secureRandom) {
        return Sm2SignatureUtil.encodeDer(doFinal(secureRandom));
    }

    public byte[] doFinalDer() {
        return doFinalDer(SecureRandoms.getDefault());
    }
}
