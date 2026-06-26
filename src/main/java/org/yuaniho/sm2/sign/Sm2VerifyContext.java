package org.yuaniho.sm2.sign;


import org.yuaniho.sm2.key.Sm2PublicKey;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.sm3.Sm3Digest;

public final class Sm2VerifyContext {
    private final Sm2PublicKey publicKey;
    private final Sm3Digest digest;
    private final byte[] za;

    public Sm2VerifyContext(Sm2PublicKey publicKey, byte[] userId) {
        if (publicKey == null || userId == null) {
            throw new GmSSLException("Invalid sm2-verify-context initialization parameters");
        }

        this.publicKey = publicKey;
        this.digest = new Sm3Digest();
        this.za = Sm2ZA.compute(publicKey, userId);
        this.digest.update(za);
    }

    public Sm2VerifyContext(Sm2PublicKey publicKey) {
        this(publicKey, Sm2ZA.defaultUserId());
    }

    public Sm2VerifyContext update(byte[] data, int offset, int length) {
        if (data == null) {
            throw new GmSSLException("Invalid sm2-verify-context update input");
        }

        digest.update(data, offset, length);
        return this;
    }

    public Sm2VerifyContext update(byte[] data) {
        if (data == null) {
            throw new GmSSLException("Invalid sm2-verify-context update input");
        }

        return update(data, 0, data.length);
    }

    public void reset() {
        digest.reset();
        digest.update(za);
    }

    public boolean doFinal(Sm2Signature signature) {
        byte[] e = digest.doFinal();
        try {
            return Sm2Signer.verifyDigest(publicKey, e, signature);
        } finally {
            Bytes.clear(e);
            reset();
        }
    }

    public boolean doFinalDer(byte[] derSignature) {
        byte[] e = digest.doFinal();
        try {
            return Sm2Signer.verifyDigestDer(publicKey, e, derSignature);
        } finally {
            Bytes.clear(e);
            reset();
        }
    }
}
