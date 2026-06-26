package org.yuaniho.sm9.sign;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.sm3.Sm3Digest;
import org.yuaniho.sm9.base.Sm9Hash;

public final class Sm9VerifyContext {
    private final Sm9SignPublicKey publicKey;
    private final byte[] id;
    private final Sm3Digest digest;

    public Sm9VerifyContext(Sm9SignPublicKey publicKey, byte[] id) {
        if (publicKey == null || id == null) {
            throw new GmSSLException("Invalid sm9-verify-context initialization parameters");
        }
        this.publicKey = publicKey;
        this.id = Bytes.copy(id);
        this.digest = Sm9Hash.h2Digest();
    }

    public Sm9VerifyContext update(byte[] data, int offset, int length) {
        if (data == null) {
            throw new GmSSLException("Invalid sm9-verify-context update input");
        }

        this.digest.update(data, offset, length);
        return this;
    }

    public Sm9VerifyContext update(byte[] data) {
        if (data == null) {
            throw new GmSSLException("Invalid sm9-verify-context update input");
        }

        return update(data, 0, data.length);
    }

    public void reset() {
        this.digest.reset();
        this.digest.update(Sm9Hash.HASH2_PREFIX);
    }

    public boolean doFinal(Sm9Signature signature) {
        try {
            return Sm9Signer.verifyH2(publicKey, id, digest, signature);
        } finally {
            reset();
        }
    }

    public boolean doFinalRaw(byte[] rawSignature) {
        try {
            return Sm9Signer.verifyH2(publicKey, id, digest, Sm9SignatureUtil.decodeRaw(rawSignature));
        } catch (GmSSLException e) {
            return false;
        } finally {
            reset();
        }
    }

    public boolean doFinalRawConstantTime(byte[] rawSignature) {
        try {
            Sm9Signature signature = Sm9SignatureUtil.decodeRaw(rawSignature);
            boolean ok = Sm9Signer.verifyH2(publicKey, id, digest, signature);
            byte[] expected = ok ? Sm9SignatureUtil.encodeRaw(signature) : new byte[rawSignature.length];
            return ok && org.yuaniho.core.ConstantTime.equals(rawSignature, expected);
        } catch (GmSSLException e) {
            return false;
        } finally {
            reset();
        }
    }
}
