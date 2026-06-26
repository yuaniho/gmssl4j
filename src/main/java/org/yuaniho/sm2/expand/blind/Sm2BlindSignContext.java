package org.yuaniho.sm2.expand.blind;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.SecureRandoms;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.ec.EcDraft;
import org.yuaniho.crypto.ec.EcMath;
import org.yuaniho.crypto.ec.EcPoint;
import org.yuaniho.crypto.ec.EcPointUtil;
import org.yuaniho.crypto.math.LIRandom;
import org.yuaniho.crypto.math.ModDraft;
import org.yuaniho.crypto.math.OrderMod;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.sm2.curve.Sm2Precompute;
import org.yuaniho.sm2.key.Sm2PublicKey;
import org.yuaniho.sm2.sign.Sm2Signature;
import org.yuaniho.sm2.sign.Sm2ZA;
import org.yuaniho.sm3.Sm3Digest;

import java.security.SecureRandom;

public final class Sm2BlindSignContext {
    private final Sm2PublicKey publicKey;
    private final SecureRandom random;
    private final Sm3Digest digest;
    private Uint256 blindFactorA;
    private Uint256 blindFactorB;
    private Uint256 r;
    private boolean finished;

    public Sm2BlindSignContext(Sm2PublicKey publicKey) {
        this(publicKey, Sm2ZA.defaultUserId(), SecureRandoms.getDefault());
    }

    public Sm2BlindSignContext(Sm2PublicKey publicKey, byte[] userId) {
        this(publicKey, userId, SecureRandoms.getDefault());
    }

    public Sm2BlindSignContext(Sm2PublicKey publicKey, byte[] userId, SecureRandom random) {
        if (publicKey == null || userId == null || random == null) {
            throw new GmSSLException("Invalid SM2 blind sign context");
        }
        this.publicKey = publicKey;
        this.random = random;
        this.digest = new Sm3Digest();
        byte[] z = Sm2ZA.compute(publicKey, userId);
        try {
            this.digest.update(z);
        } finally {
            Bytes.clear(z);
        }
    }

    public Sm2BlindSignContext update(byte[] data) {
        if (data == null) {
            throw new GmSSLException("Invalid SM2 blind sign update input");
        }
        return update(data, 0, data.length);
    }

    public Sm2BlindSignContext update(byte[] data, int offset, int length) {
        checkNotFinished();
        Bytes.checkRange(data, offset, length);
        digest.update(data, offset, length);
        return this;
    }

    public Sm2BlindMessage doFinal(Sm2BlindCommitment commitment) {
        if (commitment == null) {
            throw new GmSSLException("Invalid SM2 blind sign commitment");
        }
        return doFinal(commitment.commitmentRef());
    }

    public Sm2BlindMessage doFinal(byte[] commitment) {
        checkNotFinished();
        if (commitment == null) {
            throw new GmSSLException("Invalid SM2 blind sign commitment");
        }

        EcCurve curve = publicKey.curve();
        OrderMod n = curve.order();
        EcDraft ecDraft = new EcDraft();
        ModDraft modDraft = new ModDraft();
        EcPoint k = EcPoint.infinity();
        EcPoint aK = EcPoint.infinity();
        EcPoint bG = EcPoint.infinity();
        EcPoint blindedPoint = EcPoint.infinity();
        Uint256 e = Uint256.fromBytes(digest.doFinal());
        Uint256 x = Uint256.zero();
        Uint256 rPlusB = Uint256.zero();
        Uint256 invA = Uint256.zero();
        Uint256 blindedR = Uint256.zero();

        try {
            n.normalize(e, e, modDraft);
            blindFactorA = LIRandom.nonZeroOrderElement(n, random);
            blindFactorB = LIRandom.nonZeroOrderElement(n, random);

            EcPointUtil.decode(curve, commitment, k, ecDraft);
            EcMath.scalarMultiply(curve, k, blindFactorA, aK, ecDraft);
            Sm2Precompute.generatorMultiply(curve, blindFactorB, bG, ecDraft);
            EcMath.add(curve, aK, bG, blindedPoint, ecDraft);
            if (blindedPoint.isInfinity()) {
                throw new GmSSLException("Invalid SM2 blind commitment");
            }
            EcMath.toAffine(curve, blindedPoint, ecDraft);

            n.normalize(blindedPoint.x(), x, modDraft);
            r = Uint256.zero();
            n.add(x, e, r, modDraft);
            if (r.isZero()) {
                throw new GmSSLException("Invalid SM2 blind message value");
            }

            rPlusB.set(r);
            n.add(rPlusB, blindFactorB, modDraft);
            n.inverse(blindFactorA, invA, modDraft);
            n.multiply(invA, rPlusB, blindedR, modDraft);
            if (blindedR.isZero()) {
                throw new GmSSLException("Invalid SM2 blind message value");
            }

            finished = true;
            return new Sm2BlindMessage(blindedR);
        } finally {
            k.clear();
            aK.clear();
            bG.clear();
            blindedPoint.clear();
            e.clear();
            x.clear();
            rPlusB.clear();
            invA.clear();
            blindedR.clear();
            ecDraft.clear();
            modDraft.clear();
        }
    }

    public Sm2Signature unblind(Sm2BlindSignature blindSignature) {
        if (!finished || blindFactorA == null || blindFactorB == null || r == null) {
            throw new GmSSLException("SM2 blind sign context is not finished");
        }
        if (blindSignature == null) {
            throw new GmSSLException("Invalid SM2 blind signature");
        }

        OrderMod n = publicKey.curve().order();
        ModDraft draft = new ModDraft();
        Uint256 s = Uint256.zero();

        try {
            n.multiply(blindSignature.sRef(), blindFactorA, s, draft);
            n.add(s, blindFactorB, draft);
            if (s.isZero()) {
                throw new GmSSLException("Invalid SM2 signature value");
            }
            return new Sm2Signature(publicKey.curve(), r, s);
        } finally {
            s.clear();
            draft.clear();
            clear();
        }
    }

    public void clear() {
        if (blindFactorA != null) {
            blindFactorA.clear();
            blindFactorA = null;
        }
        if (blindFactorB != null) {
            blindFactorB.clear();
            blindFactorB = null;
        }
        if (r != null) {
            r.clear();
            r = null;
        }
        digest.reset();
    }

    private void checkNotFinished() {
        if (finished) {
            throw new GmSSLException("SM2 blind sign context already finished");
        }
    }
}
