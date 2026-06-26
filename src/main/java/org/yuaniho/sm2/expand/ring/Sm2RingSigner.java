package org.yuaniho.sm2.expand.ring;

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
import org.yuaniho.sm2.key.Sm2Keys;
import org.yuaniho.sm2.key.Sm2PrivateKey;
import org.yuaniho.sm2.key.Sm2PublicKey;
import org.yuaniho.sm2.sign.Sm2ZA;
import org.yuaniho.sm3.Sm3Digest;

import java.security.SecureRandom;
import java.util.Arrays;

public final class Sm2RingSigner {
    public static final int MAX_SIGNERS = 32;

    private Sm2RingSigner() {}

    public static Sm2RingSignature signDigest(
            Sm2PrivateKey signKey,
            Sm2PublicKey[] publicKeys,
            byte[] digest) {
        return signDigest(signKey, publicKeys, digest, SecureRandoms.getDefault());
    }

    public static Sm2RingSignature signDigest(
            Sm2PrivateKey signKey,
            Sm2PublicKey[] publicKeys,
            byte[] digest,
            SecureRandom random) {
        if (signKey == null || digest == null || random == null) {
            throw new GmSSLException("Invalid SM2 ring sign input");
        }
        if (digest.length != Sm3Digest.DIGEST_SIZE) {
            throw new GmSSLException("Invalid SM2 ring digest length");
        }

        Sm2PublicKey[] keys = checkPublicKeys(signKey.curve(), publicKeys);
        EcCurve curve = signKey.curve();
        OrderMod n = curve.order();
        EcDraft ecDraft = new EcDraft();
        ModDraft modDraft = new ModDraft();
        Uint256 e = Uint256.fromBytes(digest);
        Uint256 k = Uint256.zero();
        Uint256 r = Uint256.zero();
        Uint256 r0 = Uint256.zero();
        Uint256 s = Uint256.zero();
        Uint256 t = Uint256.zero();
        Uint256 rd = Uint256.zero();
        Uint256 d = signKey.valueRef();
        Uint256 onePlusD = d.copy();
        Uint256 invOnePlusD = Uint256.zero();
        EcPoint signerPublic = Sm2Keys.publicKeyFromPrivate(signKey).pointRef();
        EcPoint rPoint = EcPoint.infinity();
        EcPoint sG = EcPoint.infinity();
        EcPoint tP = EcPoint.infinity();
        EcPoint sum = EcPoint.infinity();
        Uint256[] sVec = new Uint256[keys.length];

        try {
            n.normalize(e, modDraft);
            int signIndex = findSignerIndex(curve, signerPublic, keys, ecDraft);
            n.add(onePlusD, Uint256.one(), modDraft);
            n.inverse(onePlusD, invOnePlusD, modDraft);

            LIRandom.nonZeroOrderElement(n, k, random);
            Sm2Precompute.generatorMultiply(curve, k, rPoint, ecDraft);
            EcMath.toAffine(curve, rPoint, ecDraft);

            int i = (signIndex + 1) % keys.length;
            while (i != signIndex) {
                r.set(rPoint.x());
                n.add(r, e, modDraft);
                if (i == 0) {
                    r0.set(r);
                }

                sVec[i] = LIRandom.nonZeroOrderElement(n, random);
                t.set(sVec[i]);
                n.add(t, r, modDraft);
                computeRingPoint(curve, keys[i].pointRef(), sVec[i], t, rPoint, sG, tP, sum, ecDraft);
                i = (i + 1) % keys.length;
            }

            r.set(rPoint.x());
            n.add(r, e, modDraft);
            if (signIndex == 0) {
                r0.set(r);
            }
            sVec[signIndex] = Uint256.zero();

            n.multiply(r, d, rd, modDraft);
            s.set(k);
            n.subtract(s, rd, modDraft);
            n.multiply(s, invOnePlusD, sVec[signIndex], modDraft);

            return new Sm2RingSignature(r0, sVec);
        } finally {
            clear(sVec);
            e.clear();
            k.clear();
            r.clear();
            r0.clear();
            s.clear();
            t.clear();
            rd.clear();
            onePlusD.clear();
            invOnePlusD.clear();
            signerPublic.clear();
            rPoint.clear();
            sG.clear();
            tP.clear();
            sum.clear();
            ecDraft.clear();
            modDraft.clear();
        }
    }

    public static byte[] signDigestDer(
            Sm2PrivateKey signKey,
            Sm2PublicKey[] publicKeys,
            byte[] digest) {
        return Sm2RingSignatureUtil.encodeDer(signDigest(signKey, publicKeys, digest));
    }

    public static byte[] signDigestDer(
            Sm2PrivateKey signKey,
            Sm2PublicKey[] publicKeys,
            byte[] digest,
            SecureRandom random) {
        return Sm2RingSignatureUtil.encodeDer(signDigest(signKey, publicKeys, digest, random));
    }

    static byte[] digestWithZ(Sm2PublicKey[] publicKeys, byte[] userId, byte[] message) {
        if (message == null) {
            throw new GmSSLException("Invalid SM2 ring message");
        }
        Sm2PublicKey[] sorted = sortPublicKeys(checkPublicKeys(null, publicKeys));
        byte[] z = computeZa(sorted, userId);
        try {
            Sm3Digest digest = new Sm3Digest();
            digest.update(z);
            digest.update(message);
            return digest.doFinal();
        } finally {
            Bytes.clear(z);
        }
    }

    static byte[] computeZa(Sm2PublicKey[] publicKeys, byte[] userId) {
        if (userId == null) {
            throw new GmSSLException("Invalid SM2 ring user id");
        }

        Sm2PublicKey[] keys = checkPublicKeys(null, publicKeys);
        EcCurve curve = keys[0].curve();
        EcDraft draft = new EcDraft();
        EcPoint point = EcPoint.infinity();

        try {
            point.set(keys[0].pointRef());
            for (int i = 1; i < keys.length; i++) {
                EcMath.add(curve, point, keys[i].pointRef(), point, draft);
            }
            EcMath.toAffine(curve, point, draft);
            return Sm2ZA.compute(new Sm2PublicKey(curve, point), userId);
        } finally {
            point.clear();
            draft.clear();
        }
    }

    static Sm2PublicKey[] sortPublicKeys(Sm2PublicKey[] publicKeys) {
        Sm2PublicKey[] sorted = publicKeys.clone();
        Arrays.sort(sorted, Sm2RingSigner::comparePublicKey);
        return sorted;
    }

    static Sm2PublicKey[] checkPublicKeys(EcCurve curve, Sm2PublicKey[] publicKeys) {
        if (publicKeys == null || publicKeys.length == 0 || publicKeys.length > MAX_SIGNERS) {
            throw new GmSSLException("Invalid SM2 ring public keys");
        }
        EcCurve actualCurve = curve;
        Sm2PublicKey[] keys = new Sm2PublicKey[publicKeys.length];
        for (int i = 0; i < publicKeys.length; i++) {
            if (publicKeys[i] == null) {
                throw new GmSSLException("Invalid SM2 ring public key");
            }
            if (actualCurve == null) {
                actualCurve = publicKeys[i].curve();
            } else if (publicKeys[i].curve() != actualCurve) {
                throw new GmSSLException("SM2 ring public key curve mismatch");
            }
            keys[i] = publicKeys[i];
        }
        return keys;
    }

    static void computeRingPoint(
            EcCurve curve,
            EcPoint publicPoint,
            Uint256 s,
            Uint256 t,
            EcPoint out,
            EcPoint sG,
            EcPoint tP,
            EcPoint sum,
            EcDraft draft) {
        Sm2Precompute.generatorMultiply(curve, s, sG, draft);
        EcMath.scalarMultiply(curve, publicPoint, t, tP, draft);
        EcMath.add(curve, sG, tP, sum, draft);
        EcMath.toAffine(curve, sum, draft);
        out.set(sum);
    }

    private static int findSignerIndex(EcCurve curve, EcPoint signerPublic, Sm2PublicKey[] publicKeys, EcDraft draft) {
        EcMath.toAffine(curve, signerPublic, draft);
        for (int i = 0; i < publicKeys.length; i++) {
            if (samePoint(signerPublic, publicKeys[i].pointRef())) {
                return i;
            }
        }
        throw new GmSSLException("SM2 ring public keys do not contain signer");
    }

    private static boolean samePoint(EcPoint left, EcPoint right) {
        return left.x().equals(right.x()) && left.y().equals(right.y());
    }

    private static int comparePublicKey(Sm2PublicKey left, Sm2PublicKey right) {
        byte[] a = EcPointUtil.encodeRaw(left.curve(), left.pointRef());
        byte[] b = EcPointUtil.encodeRaw(right.curve(), right.pointRef());
        try {
            for (int i = 0; i < a.length; i++) {
                int diff = (a[i] & 0xff) - (b[i] & 0xff);
                if (diff != 0) {
                    return diff;
                }
            }
            return 0;
        } finally {
            Bytes.clear(a);
            Bytes.clear(b);
        }
    }

    private static void clear(Uint256[] values) {
        if (values == null) {
            return;
        }
        for (Uint256 value : values) {
            if (value != null) {
                value.clear();
            }
        }
    }
}
