package org.yuaniho.sm2.expand.blind;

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
import org.yuaniho.sm2.curve.Sm2Curve;
import org.yuaniho.sm2.curve.Sm2Precompute;
import org.yuaniho.sm2.key.Sm2PrivateKey;

import java.security.SecureRandom;

public final class Sm2BlindSigner {
    private Sm2BlindSigner() {}

    public static Sm2BlindCommitment commit() {
        return commit(SecureRandoms.getDefault());
    }

    public static Sm2BlindCommitment commit(SecureRandom random) {
        if (random == null) {
            throw new GmSSLException("Invalid SM2 blind commit input");
        }

        EcCurve curve = Sm2Curve.curve();
        OrderMod n = curve.order();
        EcDraft draft = new EcDraft();
        Uint256 k = Uint256.zero();
        EcPoint point = EcPoint.infinity();

        try {
            LIRandom.nonZeroOrderElement(n, k, random);
            Sm2Precompute.generatorMultiply(curve, k, point, draft);
            EcMath.toAffine(curve, point, draft);
            return new Sm2BlindCommitment(EcPointUtil.encodeCompressed(curve, point, draft), k);
        } finally {
            k.clear();
            point.clear();
            draft.clear();
        }
    }

    public static Sm2BlindSignature sign(
            Sm2PrivateKey privateKey,
            Sm2BlindCommitment commitment,
            Sm2BlindMessage message) {
        if (commitment == null) {
            throw new GmSSLException("Invalid SM2 blind sign commitment");
        }
        return sign(privateKey, commitment.nonceRef(), message);
    }

    public static Sm2BlindSignature sign(
            Sm2PrivateKey privateKey,
            Uint256 nonce,
            Sm2BlindMessage message) {
        if (privateKey == null || nonce == null || message == null) {
            throw new GmSSLException("Invalid SM2 blind sign input");
        }

        EcCurve curve = privateKey.curve();
        OrderMod n = curve.order();
        ModDraft draft = new ModDraft();
        Uint256 d = privateKey.valueRef();
        Uint256 k = nonce;
        Uint256 r = message.rRef();

        if (!validOrderElement(curve, k) || !validOrderElement(curve, r)) {
            throw new GmSSLException("Invalid SM2 blind sign value");
        }

        Uint256 rd = Uint256.zero();
        Uint256 kMinusRd = Uint256.zero();
        Uint256 onePlusD = d.copy();
        Uint256 invOnePlusD = Uint256.zero();
        Uint256 s = Uint256.zero();

        try {
            n.multiply(r, d, rd, draft);
            kMinusRd.set(k);
            n.subtract(kMinusRd, rd, draft);
            n.add(onePlusD, Uint256.one(), draft);
            n.inverse(onePlusD, invOnePlusD, draft);
            n.multiply(invOnePlusD, kMinusRd, s, draft);
            if (s.isZero()) {
                throw new GmSSLException("Invalid SM2 blind signature value");
            }
            return new Sm2BlindSignature(s);
        } finally {
            rd.clear();
            kMinusRd.clear();
            onePlusD.clear();
            invOnePlusD.clear();
            s.clear();
            draft.clear();
        }
    }

    static boolean validOrderElement(EcCurve curve, Uint256 value) {
        return curve != null
                && value != null
                && !value.isZero()
                && value.compareTo(curve.n()) < 0;
    }
}
