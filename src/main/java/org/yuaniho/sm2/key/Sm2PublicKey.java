package org.yuaniho.sm2.key;


import org.yuaniho.sm2.curve.Sm2Curve;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.ec.EcDraft;
import org.yuaniho.crypto.ec.EcMath;
import org.yuaniho.crypto.ec.EcPoint;
import org.yuaniho.crypto.ec.EcPrecomputeTable;
import org.yuaniho.tag.AlgorithmTag;

import java.security.PublicKey;

public final class Sm2PublicKey implements PublicKey {
    private static final long serialVersionUID = 1L;
    private static final int PRECOMPUTE_WINDOW_SIZE = 4;

    private final EcCurve curve;
    private final EcPoint q;
    private transient EcPrecomputeTable precomputeTable;

    public Sm2PublicKey(EcPoint q) {
        this(Sm2Curve.curve(), q);
    }

    public Sm2PublicKey(EcCurve curve, EcPoint q) {
        if (curve == null || q == null) {
            throw new GmSSLException("Invalid SM2 public key");
        }

        EcDraft draft = new EcDraft();
        EcPoint copy = q.copy();

        if (!EcMath.isValidPublicPoint(curve, copy, draft)) {
            throw new GmSSLException("Invalid SM2 public key point");
        }

        EcMath.toAffine(curve, copy, draft);
        this.curve = curve;
        this.q = copy;
    }

    public EcCurve curve() {
        return curve;
    }

    public EcPoint point() {
        return q.copy();
    }

    public EcPoint pointRef() {
        return q;
    }

    public synchronized EcPrecomputeTable precomputeTable() {
        if (precomputeTable == null) {
            precomputeTable = EcMath.precompute(curve, q, PRECOMPUTE_WINDOW_SIZE, new EcDraft());
        }
        return precomputeTable;
    }

    @Override
    public String getAlgorithm() {
        return AlgorithmTag.SM2;
    }

    @Override
    public String getFormat() {
        return "X.509";
    }

    @Override
    public byte[] getEncoded() {
        return Sm2Keys.encodePublicKeyX509(this);
    }
}
