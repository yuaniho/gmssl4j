package org.yuaniho.sm2.cipher;

import org.yuaniho.sm2.curve.Sm2Curve;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.ec.EcDraft;
import org.yuaniho.crypto.ec.EcMath;
import org.yuaniho.crypto.ec.EcPoint;
import org.yuaniho.sm3.Sm3Digest;

public final class Sm2Ciphertext {
    private final EcCurve curve;
    private final EcPoint c1;
    private final byte[] c2;
    private final byte[] c3;

    public Sm2Ciphertext(EcPoint c1, byte[] c2, byte[] c3) {
        this(Sm2Curve.curve(), c1, c2, c3);
    }

    public Sm2Ciphertext(EcCurve curve, EcPoint c1, byte[] c2, byte[] c3) {
        checkInput(curve, c1, c2, c3);

        EcDraft draft = new EcDraft();
        EcPoint c1Copy = c1.copy();
        if (!EcMath.isValidPublicPoint(curve, c1Copy, draft)) {
            throw new GmSSLException("Invalid SM2 ciphertext point");
        }
        EcMath.toAffine(curve, c1Copy, draft);

        this.curve = curve;
        this.c1 = c1Copy;
        this.c2 = c2.clone();
        this.c3 = c3.clone();
    }

    private Sm2Ciphertext(EcCurve curve, EcPoint c1, byte[] c2, byte[] c3, boolean trusted) {
        checkInput(curve, c1, c2, c3);
        this.curve = curve;
        this.c1 = c1;
        this.c2 = c2;
        this.c3 = c3;
    }

    static Sm2Ciphertext trusted(EcCurve curve, EcPoint c1, byte[] c2, byte[] c3) {
        return new Sm2Ciphertext(curve, c1, c2, c3, true);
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

    public byte[] c2() {
        return c2.clone();
    }

    public byte[] c2Ref() {
        return c2;
    }

    public byte[] c3() {
        return c3.clone();
    }

    public byte[] c3Ref() {
        return c3;
    }

    private static void checkInput(EcCurve curve, EcPoint c1, byte[] c2, byte[] c3) {
        if (curve == null || c1 == null || c2 == null || c3 == null) {
            throw new GmSSLException("Invalid SM2 ciphertext");
        }
        if (c2.length == 0 || c3.length != Sm3Digest.DIGEST_SIZE) {
            throw new GmSSLException("Invalid SM2 ciphertext length");
        }
    }
}
