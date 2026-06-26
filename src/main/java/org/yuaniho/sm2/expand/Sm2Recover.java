package org.yuaniho.sm2.expand;


import org.yuaniho.sm2.curve.Sm2Precompute;
import org.yuaniho.sm2.curve.Sm2PrimeMod;
import org.yuaniho.sm2.key.Sm2PublicKey;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.ec.EcDraft;
import org.yuaniho.crypto.ec.EcMath;
import org.yuaniho.crypto.ec.EcPoint;
import org.yuaniho.crypto.math.ModDraft;
import org.yuaniho.crypto.math.OrderMod;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.sm2.sign.Sm2Signature;
import org.yuaniho.sm2.sign.Sm2Signer;
import org.yuaniho.sm3.Sm3Digest;

import java.util.ArrayList;
import java.util.List;

public final class Sm2Recover {
    private static final Uint256 P = Uint256.fromHex(
            "fffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff");

    private static final Uint256 N = Uint256.fromHex(
            "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123");
    private static final Uint256 P_MINUS_N = Uint256.fromHex(
            "000000000000000000000000000000008dfc2093de39fad5ac440bf6c62abedc");

    private static final Uint256 B = Uint256.fromHex(
            "28e9fa9e9d9f5e344d5a9e4bcf6509a7f39789f515ab8f92ddbcbd414d940e93");

    private static final Sm2PrimeMod FIELD = new Sm2PrimeMod();

    private Sm2Recover() {}

    public static Sm2PublicKey[] recoverPublicKeys(Sm2Signature signature, byte[] digest) {
        if (signature == null || digest == null) {
            throw new GmSSLException("Invalid SM2 recover input");
        }
        if (digest.length != Sm3Digest.DIGEST_SIZE) {
            throw new GmSSLException("Invalid SM2 digest length");
        }

        Uint256 r = signature.rRef();
        Uint256 s = signature.sRef();

        if (!isValidOrderElement(r) || !isValidOrderElement(s)) {
            return new Sm2PublicKey[0];
        }

        EcCurve curve = signature.curve();
        OrderMod n = curve.order();
        EcDraft ecDraft = new EcDraft();
        ModDraft modDraft = new ModDraft();

        Uint256 t = r.copy();
        n.add(t, s, modDraft);

        if (t.isZero()) {
            return new Sm2PublicKey[0];
        }

        Uint256 e = Uint256.fromBytes(digest);
        Uint256 x0 = r.copy();
        n.subtract(x0, e, modDraft);

        List<Sm2PublicKey> keys = new ArrayList<>(4);

        recoverFromXCandidate(curve, signature, digest, x0, t, keys, ecDraft, modDraft);

        if (x0.compareTo(P_MINUS_N) < 0) {
            Uint256 x1 = x0.copy();
            x1.add(N).clearOverflow();

            if (x1.compareTo(P) < 0) {
                recoverFromXCandidate(curve, signature, digest, x1, t, keys, ecDraft, modDraft);
            }
        }

        return keys.toArray(new Sm2PublicKey[0]);
    }

    public static Sm2Signature conjugate(Sm2Signature signature) {
        if (signature == null) {
            throw new GmSSLException("Null SM2 signature");
        }

        /*
         * t = r + s mod n
         * R = sG + tP
         */
        throw new GmSSLException("SM2 signature has no public conjugate form");
    }

    private static void recoverFromXCandidate(
            EcCurve curve,
            Sm2Signature signature,
            byte[] digest,
            Uint256 x,
            Uint256 t,
            List<Sm2PublicKey> keys,
            EcDraft ecDraft,
            ModDraft modDraft) {
        Uint256 y = Uint256.zero();

        if (!recoverY(x, y, modDraft)) {
            return;
        }

        /*
         * y
         */
        recoverFromR(curve, signature, digest, x, y, t, keys, ecDraft, modDraft);

        /*
         * p - y
         */
        if (!y.isZero()) {
            Uint256 negY = Uint256.zero();
            Sm2PrimeMod.negate(y, negY);
            recoverFromR(curve, signature, digest, x, negY, t, keys, ecDraft, modDraft);
        }
    }

    private static boolean recoverY(Uint256 x, Uint256 y, ModDraft draft) {
        /*
         * SM2:
         *
         * y^2 = x^3 + ax + b
         *
         * a = p - 3
         * y^2 = x^3 - 3x + b
         */
        Uint256 x2 = Uint256.zero();
        Uint256 x3 = Uint256.zero();
        Uint256 threeX = Uint256.zero();
        Uint256 rhs = Uint256.zero();

        Sm2PrimeMod.square(x, x2);
        Sm2PrimeMod.multiply(x2, x, x3);

        Sm2PrimeMod.add(x, x, threeX);
        Sm2PrimeMod.add(threeX, x, threeX);

        Sm2PrimeMod.subtract(x3, threeX, rhs);
        Sm2PrimeMod.add(rhs, B, rhs);

        return FIELD.modSqrt(rhs, y, draft);
    }

    private static void recoverFromR(
            EcCurve curve,
            Sm2Signature signature,
            byte[] digest,
            Uint256 rx,
            Uint256 ry,
            Uint256 t,
            List<Sm2PublicKey> keys,
            EcDraft ecDraft,
            ModDraft modDraft) {
        OrderMod n = curve.order();

        /*
         * R = (rx, ry)
         */
        EcPoint rPoint = EcPoint.affine(rx, ry);

        /*
         * P = t^-1 * (R - sG)
         * P = (-s * t^-1)G + (t^-1)R
         */
        Uint256 tInv = Uint256.zero();
        n.inverse(t, tInv, modDraft);

        Uint256 u1 = Uint256.zero();
        Uint256 u2 = Uint256.zero();

        /*
         * u1 = -s mod n
         */
        n.subtract(u1, signature.sRef(), modDraft);

        /*
         * u1 = -s * tInv mod n
         */
        n.multiply(u1, tInv, u1, modDraft);

        /*
         * u2 = tInv
         */
        u2.set(tInv);
        EcPoint u1G = EcPoint.infinity();
        EcPoint u2R = EcPoint.infinity();
        EcPoint q = EcPoint.infinity();

        Sm2Precompute.generatorMultiply(curve, u1, u1G, ecDraft);
        EcMath.scalarMultiply(curve, rPoint, u2, u2R, ecDraft);
        EcMath.add(curve, u1G, u2R, q, ecDraft);

        if (q.isInfinity()) {
            return;
        }

        EcMath.toAffine(curve, q, ecDraft);

        Sm2PublicKey publicKey;

        try {
            publicKey = new Sm2PublicKey(q);
        } catch (GmSSLException e) {
            return;
        }
        if (!Sm2Signer.verifyDigest(publicKey, digest, signature)) {
            return;
        }

        if (!contains(keys, publicKey)) {
            keys.add(publicKey);
        }
    }

    private static boolean isValidOrderElement(Uint256 x) {
        return x != null
                && !x.isZero()
                && x.compareTo(N) < 0;
    }

    private static boolean contains(List<Sm2PublicKey> keys, Sm2PublicKey key) {
        EcPoint p = key.pointRef();

        for (Sm2PublicKey k : keys) {
            EcPoint q = k.pointRef();

            if (p.x().equals(q.x()) && p.y().equals(q.y())) {
                return true;
            }
        }

        return false;
    }
}