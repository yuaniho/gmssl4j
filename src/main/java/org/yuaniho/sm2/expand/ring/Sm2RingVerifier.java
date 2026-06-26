package org.yuaniho.sm2.expand.ring;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.ec.EcDraft;
import org.yuaniho.crypto.ec.EcPoint;
import org.yuaniho.crypto.math.ModDraft;
import org.yuaniho.crypto.math.OrderMod;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.sm2.key.Sm2PublicKey;
import org.yuaniho.sm3.Sm3Digest;

public final class Sm2RingVerifier {
    private Sm2RingVerifier() {}

    public static boolean verifyDigest(
            Sm2PublicKey[] publicKeys,
            byte[] digest,
            Sm2RingSignature signature) {
        if (digest == null || signature == null) {
            throw new GmSSLException("Invalid SM2 ring verify input");
        }
        if (digest.length != Sm3Digest.DIGEST_SIZE) {
            throw new GmSSLException("Invalid SM2 ring digest length");
        }

        Sm2PublicKey[] keys = Sm2RingSigner.checkPublicKeys(null, publicKeys);
        if (signature.signerCount() != keys.length) {
            return false;
        }

        EcCurve curve = keys[0].curve();
        OrderMod n = curve.order();
        EcDraft ecDraft = new EcDraft();
        ModDraft modDraft = new ModDraft();
        Uint256 e = Uint256.fromBytes(digest);
        Uint256 r = signature.r();
        Uint256 t = Uint256.zero();
        EcPoint out = EcPoint.infinity();
        EcPoint sG = EcPoint.infinity();
        EcPoint tP = EcPoint.infinity();
        EcPoint sum = EcPoint.infinity();

        try {
            n.normalize(e, modDraft);
            for (int i = 0; i < keys.length; i++) {
                t.set(signature.sRef(i));
                n.add(t, r, modDraft);
                Sm2RingSigner.computeRingPoint(
                        curve, keys[i].pointRef(), signature.sRef(i), t, out, sG, tP, sum, ecDraft);
                r.set(out.x());
                n.add(r, e, modDraft);
            }
            return r.equals(signature.rRef());
        } catch (GmSSLException e1) {
            return false;
        } finally {
            e.clear();
            r.clear();
            t.clear();
            out.clear();
            sG.clear();
            tP.clear();
            sum.clear();
            ecDraft.clear();
            modDraft.clear();
        }
    }

    public static boolean verifyDigestDer(
            Sm2PublicKey[] publicKeys,
            byte[] digest,
            byte[] derSignature) {
        if (derSignature == null) {
            throw new GmSSLException("Invalid SM2 ring DER signature");
        }

        Sm2RingSignature signature;
        try {
            signature = Sm2RingSignatureUtil.decodeDer(derSignature);
        } catch (GmSSLException e) {
            return false;
        }
        return verifyDigest(publicKeys, digest, signature);
    }
}
