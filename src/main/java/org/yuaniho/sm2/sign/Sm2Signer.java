package org.yuaniho.sm2.sign;

import org.yuaniho.sm2.curve.Sm2Precompute;
import org.yuaniho.sm2.key.Sm2PrivateKey;
import org.yuaniho.sm2.key.Sm2PublicKey;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.Base64Util;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.Hex;
import org.yuaniho.core.SecureRandoms;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.ec.EcDraft;
import org.yuaniho.crypto.ec.EcMath;
import org.yuaniho.crypto.ec.EcPoint;
import org.yuaniho.crypto.math.LIRandom;
import org.yuaniho.crypto.math.ModDraft;
import org.yuaniho.crypto.math.OrderMod;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.sm3.Sm3Digest;

import java.security.SecureRandom;

public final class Sm2Signer {
    private Sm2Signer() {}

    public static Sm2Signature sign(Sm2PrivateKey privateKey, byte[] message) {
        return sign(privateKey, Sm2ZA.defaultUserId(), message, SecureRandoms.getDefault());
    }

    public static Sm2Signature sign(Sm2PrivateKey privateKey, byte[] userId, byte[] message) {
        return sign(privateKey, userId, message, SecureRandoms.getDefault());
    }

    public static Sm2Signature sign(Sm2PrivateKey privateKey, byte[] userId, byte[] message, SecureRandom random) {
        if (privateKey == null || userId == null || message == null || random == null) {
            throw new GmSSLException("Invalid SM2 sign input");
        }
        byte[] z = computeZa(privateKey, userId);
        byte[] digest = null;
        try {
            digest = digestWithZ(z, message);
            return signDigest(privateKey, digest, random);
        } finally {
            Bytes.clear(z);
            Bytes.clear(digest);
        }
    }

    public static Sm2Signature signDigest(Sm2PrivateKey privateKey, byte[] digest) {
        return signDigest(privateKey, digest, SecureRandoms.getDefault());
    }

    public static Sm2Signature signDigest(Sm2PrivateKey privateKey, byte[] digest, SecureRandom random) {
        if (privateKey == null || digest == null || random == null) {
            throw new GmSSLException("Invalid SM2 sign digest input");
        }
        if (digest.length != Sm3Digest.DIGEST_SIZE) {
            throw new GmSSLException("Invalid SM2 digest length");
        }

        return signDigest(privateKey.curve(), privateKey.valueRef(), digest, random);
    }

    private static Sm2Signature signDigest(EcCurve curve, Uint256 d, byte[] digest, SecureRandom random) {
        OrderMod n = curve.order();
        EcDraft ecDraft = new EcDraft();
        ModDraft modDraft = new ModDraft();
        Uint256 e = Uint256.fromBytes(digest);
        Uint256 invOnePlusD = computeInvOnePlusD(curve, d);
        EcPoint kG = EcPoint.infinity();
        Uint256 k = Uint256.zero();
        Uint256 r = Uint256.zero();
        Uint256 rPlusK = Uint256.zero();
        Uint256 rd = Uint256.zero();
        Uint256 kMinusRd = Uint256.zero();
        Uint256 s = Uint256.zero();

        try {
            while (true) {
                LIRandom.nonZeroOrderElement(n, k, random);
                Sm2Precompute.generatorMultiply(curve, k, kG, ecDraft);
                EcMath.toAffine(curve, kG, ecDraft);

                r.set(e);
                n.add(r, kG.x(), modDraft);
                if (r.isZero()) {
                    continue;
                }
                rPlusK.set(r);
                n.add(rPlusK, k, modDraft);
                if (rPlusK.isZero()) {
                    continue;
                }

                n.multiply(r, d, rd, modDraft);
                kMinusRd.set(k);
                n.subtract(kMinusRd, rd, modDraft);
                n.multiply(invOnePlusD, kMinusRd, s, modDraft);
                if (s.isZero()) {
                    continue;
                }
                return new Sm2Signature(curve, r, s);
            }
        } finally {
            e.clear();
            invOnePlusD.clear();
            kG.clear();
            k.clear();
            r.clear();
            rPlusK.clear();
            rd.clear();
            kMinusRd.clear();
            s.clear();
            ecDraft.clear();
            modDraft.clear();
        }
    }
    public static byte[] signDer(Sm2PrivateKey privateKey, byte[] message) {
        return signDer(privateKey, Sm2ZA.defaultUserId(), message, SecureRandoms.getDefault());
    }

    public static byte[] signDer(Sm2PrivateKey privateKey, byte[] userId, byte[] message) {
        return signDer(privateKey, userId, message, SecureRandoms.getDefault());
    }

    public static byte[] signDer(
            Sm2PrivateKey privateKey,
            byte[] userId,
            byte[] message,
            SecureRandom random) {
        Sm2Signature signature = sign(privateKey, userId, message, random);
        return Sm2SignatureUtil.encodeDer(signature);
    }

    public static String signDerHex(Sm2PrivateKey privateKey, byte[] message) {
        return Hex.encode(signDer(privateKey, message));
    }

    public static String signDerHex(Sm2PrivateKey privateKey, byte[] userId, byte[] message) {
        return Hex.encode(signDer(privateKey, userId, message));
    }

    public static String signDerHex(
            Sm2PrivateKey privateKey,
            byte[] userId,
            byte[] message,
            SecureRandom random) {
        return Hex.encode(signDer(privateKey, userId, message, random));
    }

    public static String signDerBase64(Sm2PrivateKey privateKey, byte[] message) {
        return Base64Util.encode(signDer(privateKey, message));
    }

    public static String signDerBase64(Sm2PrivateKey privateKey, byte[] userId, byte[] message) {
        return Base64Util.encode(signDer(privateKey, userId, message));
    }

    public static String signDerBase64(
            Sm2PrivateKey privateKey,
            byte[] userId,
            byte[] message,
            SecureRandom random) {
        return Base64Util.encode(signDer(privateKey, userId, message, random));
    }
    public static byte[] signDigestDer(Sm2PrivateKey privateKey, byte[] digest) {
        return signDigestDer(privateKey, digest, SecureRandoms.getDefault());
    }

    public static byte[] signDigestDer(
            Sm2PrivateKey privateKey,
            byte[] digest,
            SecureRandom random) {
        Sm2Signature signature = signDigest(privateKey, digest, random);
        return Sm2SignatureUtil.encodeDer(signature);
    }

    public static boolean verify(Sm2PublicKey publicKey, byte[] message, Sm2Signature signature) {
        return verify(publicKey, Sm2ZA.defaultUserId(), message, signature);
    }

    public static boolean verify(Sm2PublicKey publicKey, byte[] userId, byte[] message, Sm2Signature signature) {
        if (publicKey == null || userId == null || message == null || signature == null) {
            throw new GmSSLException("Invalid SM2 verify input");
        }
        byte[] digest = digestWithZ(publicKey, userId, message);
        try {
            return verifyDigest(publicKey, digest, signature);
        } finally {
            Bytes.clear(digest);
        }
    }

    public static boolean verifyDigest(Sm2PublicKey publicKey, byte[] digest, Sm2Signature signature) {
        if (publicKey == null || digest == null || signature == null) {
            throw new GmSSLException("Invalid SM2 verify digest input");
        }
        if (digest.length != Sm3Digest.DIGEST_SIZE) {
            throw new GmSSLException("Invalid SM2 digest length");
        }
        EcCurve curve = publicKey.curve();
        if (!curve.name().equals(signature.curve().name())) {
            return false;
        }

        OrderMod n = curve.order();
        EcDraft ecDraft = new EcDraft();
        ModDraft modDraft = new ModDraft();
        Uint256 r = signature.rRef();
        Uint256 s = signature.sRef();
        Uint256 t = r.copy();
        n.add(t, s, modDraft);
        if (t.isZero()) {
            return false;
        }

        EcPoint point = EcPoint.infinity();
        EcPoint publicPoint = publicKey.pointRef();
        Sm2Precompute.doubleScalarMultiply(curve, s, publicPoint, publicKey.precomputeTable(), t, point, ecDraft);
        if (point.isInfinity()) {
            return false;
        }
        EcMath.toAffine(curve, point, ecDraft);

        Uint256 e = Uint256.fromBytes(digest);
        Uint256 rr = e;
        n.add(rr, point.x(), modDraft);
        return rr.equals(r);
    }
    public static boolean verifyDer(Sm2PublicKey publicKey, byte[] message, byte[] derSignature) {
        return verifyDer(publicKey, Sm2ZA.defaultUserId(), message, derSignature);
    }

    public static boolean verifyDer(
            Sm2PublicKey publicKey,
            byte[] userId,
            byte[] message,
            byte[] derSignature) {
        if (publicKey == null || userId == null || message == null || derSignature == null) {
            throw new GmSSLException("Invalid SM2 verify DER input");
        }

        Sm2Signature signature;

        try {
            signature = Sm2SignatureUtil.decodeDer(publicKey.curve(), derSignature);
        } catch (GmSSLException e) {
            return false;
        }

        return verify(publicKey, userId, message, signature);
    }

    public static boolean verifyDerHex(Sm2PublicKey publicKey, byte[] message, String hexSignature) {
        return verifyDer(publicKey, message, Hex.decode(hexSignature));
    }

    public static boolean verifyDerHex(
            Sm2PublicKey publicKey,
            byte[] userId,
            byte[] message,
            String hexSignature) {
        return verifyDer(publicKey, userId, message, Hex.decode(hexSignature));
    }

    public static boolean verifyDerBase64(Sm2PublicKey publicKey, byte[] message, String base64Signature) {
        return verifyDer(publicKey, message, Base64Util.decode(base64Signature));
    }

    public static boolean verifyDerBase64(
            Sm2PublicKey publicKey,
            byte[] userId,
            byte[] message,
            String base64Signature) {
        return verifyDer(publicKey, userId, message, Base64Util.decode(base64Signature));
    }

    public static boolean verifyDigestDer(
            Sm2PublicKey publicKey,
            byte[] digest,
            byte[] derSignature) {
        if (publicKey == null || digest == null || derSignature == null) {
            throw new GmSSLException("Invalid SM2 verify digest DER input");
        }

        Sm2Signature signature;

        try {
            signature = Sm2SignatureUtil.decodeDer(publicKey.curve(), derSignature);
        } catch (GmSSLException e) {
            return false;
        }

        return verifyDigest(publicKey, digest, signature);
    }

    private static byte[] digestWithZ(Sm2PublicKey publicKey, byte[] userId, byte[] message) {
        byte[] z = Sm2ZA.compute(publicKey, userId);
        try {
            return digestWithZ(z, message);
        } finally {
            Bytes.clear(z);
        }
    }

    private static byte[] digestWithZ(byte[] z, byte[] message) {
        Sm3Digest digest = new Sm3Digest();
        digest.update(z);
        digest.update(message);
        return digest.doFinal();
    }

    static byte[] computeZa(Sm2PrivateKey privateKey, byte[] userId) {
        EcCurve curve = privateKey.curve();
        Uint256 d = privateKey.valueRef();
        EcDraft draft = new EcDraft();
        EcPoint q = EcPoint.infinity();

        try {
            Sm2Precompute.generatorMultiply(curve, d, q, draft);
            EcMath.toAffine(curve, q, draft);
            return Sm2ZA.compute(new Sm2PublicKey(curve, q), userId);
        } finally {
            q.clear();
            draft.clear();
        }
    }

    private static Uint256 computeInvOnePlusD(EcCurve curve, Uint256 d) {
        OrderMod n = curve.order();
        ModDraft draft = new ModDraft();
        Uint256 onePlusD = d.copy();
        Uint256 inv = Uint256.zero();

        try {
            n.add(onePlusD, Uint256.one(), draft);
            n.inverse(onePlusD, inv, draft);
            return inv;
        } finally {
            onePlusD.clear();
            draft.clear();
        }
    }
}
