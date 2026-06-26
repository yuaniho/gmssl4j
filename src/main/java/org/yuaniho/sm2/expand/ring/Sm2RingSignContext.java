package org.yuaniho.sm2.expand.ring;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.SecureRandoms;
import org.yuaniho.sm2.key.Sm2Keys;
import org.yuaniho.sm2.key.Sm2PrivateKey;
import org.yuaniho.sm2.key.Sm2PublicKey;
import org.yuaniho.sm2.sign.Sm2ZA;
import org.yuaniho.sm3.Sm3Digest;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

public final class Sm2RingSignContext {
    private final Sm2PrivateKey signKey;
    private final byte[] userId;
    private final List<Sm2PublicKey> publicKeys;
    private final Sm3Digest digest;
    private Sm2PublicKey[] sortedPublicKeys;
    private boolean started;

    public static Sm2RingSignContext create(Sm2PrivateKey signKey) {
        return new Sm2RingSignContext(signKey, Sm2ZA.defaultUserId());
    }

    public static Sm2RingSignContext create(Sm2PrivateKey signKey, byte[] userId) {
        return new Sm2RingSignContext(signKey, userId);
    }

    public Sm2RingSignContext(Sm2PrivateKey signKey) {
        this(signKey, Sm2ZA.defaultUserId());
    }

    public Sm2RingSignContext(Sm2PrivateKey signKey, byte[] userId) {
        if (signKey == null || userId == null) {
            throw new GmSSLException("Invalid SM2 ring sign context input");
        }
        this.signKey = signKey;
        this.userId = Bytes.copy(userId);
        this.publicKeys = new ArrayList<>();
        this.publicKeys.add(Sm2Keys.publicKeyFromPrivate(signKey));
        this.digest = new Sm3Digest();
        this.started = false;
    }

    public Sm2RingSignContext addSigner(Sm2PublicKey publicKey) {
        if (started || publicKey == null) {
            throw new GmSSLException("Invalid SM2 ring signer");
        }
        if (publicKeys.size() >= Sm2RingSigner.MAX_SIGNERS) {
            throw new GmSSLException("Too many SM2 ring signers");
        }
        publicKeys.add(publicKey);
        return this;
    }

    public Sm2RingSignContext update(byte[] input) {
        if (input == null) {
            throw new GmSSLException("Invalid SM2 ring sign update input");
        }
        return update(input, 0, input.length);
    }

    public Sm2RingSignContext update(byte[] input, int offset, int length) {
        Bytes.checkRange(input, offset, length);
        initDigest();
        digest.update(input, offset, length);
        return this;
    }

    public Sm2RingSignature doFinal() {
        return doFinal(SecureRandoms.getDefault());
    }

    public Sm2RingSignature doFinal(SecureRandom random) {
        if (random == null) {
            throw new GmSSLException("Invalid SM2 ring sign random");
        }
        initDigest();
        byte[] e = digest.doFinal();
        try {
            return Sm2RingSigner.signDigest(signKey, sortedPublicKeys, e, random);
        } finally {
            Bytes.clear(e);
            resetDigest();
        }
    }

    public byte[] doFinalDer() {
        return Sm2RingSignatureUtil.encodeDer(doFinal());
    }

    public byte[] doFinalDer(SecureRandom random) {
        return Sm2RingSignatureUtil.encodeDer(doFinal(random));
    }

    private void initDigest() {
        if (started) {
            return;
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
