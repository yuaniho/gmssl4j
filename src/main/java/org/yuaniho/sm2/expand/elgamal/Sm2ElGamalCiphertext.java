package org.yuaniho.sm2.expand.elgamal;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.ec.EcDraft;
import org.yuaniho.crypto.ec.EcMath;
import org.yuaniho.crypto.ec.EcPoint;

public final class Sm2ElGamalCiphertext {
    private final EcCurve curve;
    private final EcPoint c1;
    private final EcPoint c2;

    public Sm2ElGamalCiphertext(EcCurve curve, EcPoint c1, EcPoint c2) {
        if (curve == null || c1 == null || c2 == null) {
            throw new GmSSLException("Invalid SM2 ElGamal ciphertext");
        }

        EcDraft draft = new EcDraft();
        EcPoint c1Copy = c1.copy();
        EcPoint c2Copy = c2.copy();

        if (!EcMath.isValidPublicPoint(curve, c1Copy, draft)
                || !EcMath.isValidPublicPoint(curve, c2Copy, draft)) {
            throw new GmSSLException("Invalid SM2 ElGamal ciphertext point");
        }

        EcMath.toAffine(curve, c1Copy, draft);
        EcMath.toAffine(curve, c2Copy, draft);
        this.curve = curve;
        this.c1 = c1Copy;
        this.c2 = c2Copy;
    }

    public EcCurve curve() {
        return curve;
    }

    public EcPoint c1() {
        return c1.copy();
    }

    public EcPoint c1Ref() {
        return c1;
    }

    public EcPoint c2() {
        return c2.copy();
    }

    public EcPoint c2Ref() {
        return c2;
    }
}
