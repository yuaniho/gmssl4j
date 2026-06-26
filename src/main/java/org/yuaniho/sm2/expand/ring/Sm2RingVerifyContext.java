package org.yuaniho.sm2.expand.ring;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.sm2.key.Sm2PublicKey;
import org.yuaniho.sm2.sign.Sm2ZA;
import org.yuaniho.sm3.Sm3Digest;

import java.util.ArrayList;
import java.util.List;

public final class Sm2RingVerifyContext {
    private final byte[] userId;
    private final List<Sm2PublicKey> publicKeys;
    private final Sm3Digest digest;
    private Sm2PublicKey[] sortedPublicKeys;
    private boolean started;

    public static Sm2RingVerifyContext create() {
        return new Sm2RingVerifyContext(Sm2ZA.defaultUserId());
    }

    public static Sm2RingVerifyContext create(byte[] userId) {
        return new Sm2RingVerifyContext(userId);
    }

    public Sm2RingVerifyContext() {
        this(Sm2ZA.defaultUserId());
    }

    public Sm2RingVerifyContext(byte[] userId) {
        if (userId == null) {
            throw new GmSSLException("Invalid SM2 ring verify context input");
        }
        this.userId = Bytes.copy(userId);
        this.publicKeys = new ArrayList<>();
        this.digest = new Sm3Digest();
        this.started = false;
    }

    public Sm2RingVerifyContext addSigner(Sm2PublicKey publicKey) {
        if (started || publicKey == null) {
            throw new GmSSLException("Invalid SM2 ring signer");
        }
        if (publicKeys.size() >= Sm2RingSigner.MAX_SIGNERS) {
            throw new GmSSLException("Too many SM2 ring signers");
        }
        publicKeys.add(publicKey);
        return this;
    }

    public Sm2RingVerifyContext update(byte[] input) {
        if (input == null) {
            throw new GmSSLException("Invalid SM2 ring verify update input");
        }
        return update(input, 0, input.length);
    }

    public Sm2RingVerifyContext update(byte[] input, int offset, int length) {
        Bytes.checkRange(input, offset, length);
        initDigest();
        digest.update(input, offset, length);
        return this;
    }

    public boolean verify(Sm2RingSignature signature) {
        initDigest();
        byte[] e = digest.doFinal();
        try {
            return Sm2RingVerifier.verifyDigest(sortedPublicKeys, e, signature);
        } finally {
            Bytes.clear(e);
            resetDigest();
        }
    }

    public boolean verifyDer(byte[] der) {
        initDigest();
        byte[] e = digest.doFinal();
        try {
            return Sm2RingVerifier.verifyDigestDer(sortedPublicKeys, e, der);
        } finally {
            Bytes.clear(e);
            resetDigest();
        }
    }

    private void initDigest() {
        if (started) {
            return;
        }
        if (publicKeys.isEmpty()) {
            throw new GmSSLException("SM2 ring verify context has no signer");
        }
        sortedPublicKeys = Sm2RingSigner.sortPublicKeys(publicKeys.toArray(new Sm2PublicKey[0]));
        byte[] z = Sm2RingSigner.computeZa(sortedPublicKeys, userId);
        try {
            digest.update(z);
            started = true;
        } finally {
            Bytes.clear(z);
        }
    }

    private void resetDigest() {
        digest.reset();
        sortedPublicKeys = null;
        started = false;
    }
}
