package org.yuaniho.sm9.sign;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.ConstantTime;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.SecureRandoms;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.sm3.Sm3Digest;
import org.yuaniho.sm9.base.Sm9Encoding;
import org.yuaniho.sm9.base.Sm9Hash;
import org.yuaniho.sm9.math.Fn;
import org.yuaniho.sm9.math.Fp12;
import org.yuaniho.sm9.math.G1Point;
import org.yuaniho.sm9.math.G2Point;
import org.yuaniho.sm9.math.Sm9Pairing;

import java.security.SecureRandom;

public final class Sm9Signer {
    private Sm9Signer() {}

    public static Sm9Signature sign(Sm9SignPrivateKey privateKey, byte[] message) {
        return sign(privateKey, message, SecureRandoms.getDefault());
    }

    public static Sm9Signature sign(Sm9SignPrivateKey privateKey, byte[] message, SecureRandom random) {
        if (message == null) {
            throw new GmSSLException("Invalid SM9 sign input");
        }
        Sm3Digest digest = Sm9Hash.h2Digest();
        digest.update(message);
        return signH2(privateKey, digest, random);
    }

    public static Sm9Signature signDigest(Sm9SignPrivateKey privateKey, byte[] digest) {
        return signDigest(privateKey, digest, SecureRandoms.getDefault());
    }

    public static Sm9Signature signDigest(Sm9SignPrivateKey privateKey, byte[] digest, SecureRandom random) {
        if (privateKey == null || digest == null || random == null) {
            throw new GmSSLException("Invalid SM9 sign digest input");
        }
        if (digest.length != Sm3Digest.DIGEST_SIZE) {
            throw new GmSSLException("Invalid SM9 digest length");
        }

        Sm3Digest h2 = Sm9Hash.h2Digest();
        h2.update(digest);
        return signH2(privateKey, h2, random);
    }

    static Sm9Signature signH2(Sm9SignPrivateKey privateKey, Sm3Digest digest, SecureRandom random) {
        if (privateKey == null || digest == null || random == null) {
            throw new GmSSLException("Invalid SM9 sign digest input");
        }

        Fp12 g = privateKey.generatorPairing();
        while (true) {
            Fn r = Fn.inRange(randomScalar(random));
            byte[] w = Sm9Encoding.fp12ToBytes(g.pow(r.toUint256()));
            try {
                Fn h = Sm9Hash.h2(digest, w);
                Fn l = r.subtract(h);
                if (l.isZero()) {
                    continue;
                }

                G1Point s = privateKey.point().multiply(l.toUint256());
                if (!s.isInfinity()) {
                    return new Sm9Signature(h.toUint256(), s);
                }
            } finally {
                Bytes.clear(w);
            }
        }
    }

    public static byte[] signRaw(Sm9SignPrivateKey privateKey, byte[] message) {
        return Sm9SignatureUtil.encodeRaw(sign(privateKey, message));
    }

    public static byte[] signRaw(Sm9SignPrivateKey privateKey, byte[] message, SecureRandom random) {
        return Sm9SignatureUtil.encodeRaw(sign(privateKey, message, random));
    }

    public static byte[] signDigestRaw(Sm9SignPrivateKey privateKey, byte[] digest) {
        return Sm9SignatureUtil.encodeRaw(signDigest(privateKey, digest));
    }

    public static byte[] signDigestRaw(Sm9SignPrivateKey privateKey, byte[] digest, SecureRandom random) {
        return Sm9SignatureUtil.encodeRaw(signDigest(privateKey, digest, random));
    }

    public static boolean verify(
            Sm9SignPublicKey publicKey,
            byte[] id,
            byte[] message,
            Sm9Signature signature) {
        if (message == null) {
            throw new GmSSLException("Invalid SM9 verify input");
        }
        Sm3Digest digest = Sm9Hash.h2Digest();
        digest.update(message);
        return verifyH2(publicKey, id, digest, signature);
    }

    public static boolean verifyDigest(
            Sm9SignPublicKey publicKey,
            byte[] id,
            byte[] digest,
            Sm9Signature signature) {
        if (publicKey == null || id == null || digest == null || signature == null) {
            throw new GmSSLException("Invalid SM9 verify digest input");
        }
        if (digest.length != Sm3Digest.DIGEST_SIZE) {
            throw new GmSSLException("Invalid SM9 digest length");
        }
        Sm3Digest h2 = Sm9Hash.h2Digest();
        h2.update(digest);
        return verifyH2(publicKey, id, h2, signature);
    }

    static boolean verifyH2(
            Sm9SignPublicKey publicKey,
            byte[] id,
            Sm3Digest digest,
            Sm9Signature signature) {
        if (publicKey == null || id == null || digest == null || signature == null) {
            throw new GmSSLException("Invalid SM9 verify digest input");
        }
        if (!isValidScalar(signature.hRef()) || signature.s().isInfinity() || !signature.s().isOnCurve()) {
            return false;
        }

        G2Point p = verifyPoint(publicKey.point(), id);
        if (p.isInfinity()) {
            return false;
        }

        Fp12 paired = verifyPairingValue(publicKey.generatorPairing(), p, signature);
        byte[] w = Sm9Encoding.fp12ToBytes(paired);
        try {
            Fn h2 = Sm9Hash.h2(digest, w);
            return signature.hRef().equals(h2.toUint256());
        } finally {
            Bytes.clear(w);
        }
    }

    public static boolean verifyRaw(
            Sm9SignPublicKey publicKey,
            byte[] id,
            byte[] message,
            byte[] rawSignature) {
        if (rawSignature == null) {
            throw new GmSSLException("Null SM9 raw signature");
        }
        try {
            return verify(publicKey, id, message, Sm9SignatureUtil.decodeRaw(rawSignature));
        } catch (GmSSLException e) {
            return false;
        }
    }

    public static boolean verifyDigestRaw(
            Sm9SignPublicKey publicKey,
            byte[] id,
            byte[] digest,
            byte[] rawSignature) {
        if (rawSignature == null) {
            throw new GmSSLException("Null SM9 raw signature");
        }
        try {
            return verifyDigest(publicKey, id, digest, Sm9SignatureUtil.decodeRaw(rawSignature));
        } catch (GmSSLException e) {
            return false;
        }
    }

    public static boolean verifyRawConstantTime(
            Sm9SignPublicKey publicKey,
            byte[] id,
            byte[] message,
            byte[] rawSignature) {
        if (rawSignature == null) {
            throw new GmSSLException("Null SM9 raw signature");
        }
        try {
            Sm9Signature signature = Sm9SignatureUtil.decodeRaw(rawSignature);
            boolean ok = verify(publicKey, id, message, signature);
            byte[] expected = ok ? Sm9SignatureUtil.encodeRaw(signature) : new byte[rawSignature.length];
            return ok && ConstantTime.equals(rawSignature, expected);
        } catch (GmSSLException e) {
            return false;
        }
    }

    public static boolean verifyDigestRawConstantTime(
            Sm9SignPublicKey publicKey,
            byte[] id,
            byte[] digest,
            byte[] rawSignature) {
        if (rawSignature == null) {
            throw new GmSSLException("Null SM9 raw signature");
        }
        try {
            Sm9Signature signature = Sm9SignatureUtil.decodeRaw(rawSignature);
            boolean ok = verifyDigest(publicKey, id, digest, signature);
            byte[] expected = ok ? Sm9SignatureUtil.encodeRaw(signature) : new byte[rawSignature.length];
            return ok && ConstantTime.equals(rawSignature, expected);
        } catch (GmSSLException e) {
            return false;
        }
    }

    static boolean isValidScalar(Uint256 value) {
        return Fn.isValid(value);
    }

    static Uint256 randomScalar(SecureRandom random) {
        return Fn.random(random).toUint256();
    }

    private static Fp12 verifyPairingValue(
            Fp12 generatorPairing,
            G2Point userPoint,
            Sm9Signature signature) {
        return Sm9Pairing.pair(userPoint, signature.s()).multiply(generatorPairing.pow(signature.hRef()));
    }

    private static G2Point verifyPoint(G2Point publicPoint, byte[] id) {
        Fn h1 = Sm9Hash.h1(id);
        return G2Point.GENERATOR.multiply(h1.toUint256()).addFull(publicPoint);
    }
}
