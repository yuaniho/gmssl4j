package org.yuaniho.sm2.expand;


import org.yuaniho.sm2.key.Sm2Keys;
import org.yuaniho.sm2.key.Sm2PrivateKey;
import org.yuaniho.sm2.key.Sm2PublicKey;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.ec.EcDraft;
import org.yuaniho.crypto.ec.EcMath;
import org.yuaniho.crypto.ec.EcPoint;
import org.yuaniho.crypto.math.Uint256;

public final class Sm2Ecdh {
    private Sm2Ecdh() {}

    private static final int SECRET_SIZE = Uint256.BYTE_SIZE;

    public static EcPoint derivePoint(Sm2PrivateKey privateKey, Sm2PublicKey peerPublicKey) {
        return derivePoint(privateKey, peerPublicKey, false);
    }

    public static EcPoint derivePointPrecomputed(Sm2PrivateKey privateKey, Sm2PublicKey peerPublicKey) {
        return derivePoint(privateKey, peerPublicKey, true);
    }

    private static EcPoint derivePoint(
            Sm2PrivateKey privateKey,
            Sm2PublicKey peerPublicKey,
            boolean usePrecompute) {
        if (privateKey == null || peerPublicKey == null) {
            throw new GmSSLException("Invalid SM2 ECDH input");
        }

        EcCurve curve = privateKey.curve();
        if (!curve.name().equals(peerPublicKey.curve().name())) {
            throw new GmSSLException("SM2 ECDH curve mismatch");
        }

        EcDraft draft = new EcDraft();
        EcPoint shared = EcPoint.infinity();

        try {
            if (usePrecompute) {
                EcMath.fixedWindowMultiply(
                        curve,
                        peerPublicKey.precomputeTable(),
                        privateKey.valueRef(),
                        shared,
                        draft);
            } else {
                EcMath.scalarMultiply(
                        curve,
                        peerPublicKey.pointRef(),
                        privateKey.valueRef(),
                        shared,
                        draft);
            }

            if (shared.isInfinity()) {
                throw new GmSSLException("Invalid SM2 ECDH shared point");
            }

            EcMath.toAffine(curve, shared, draft);
            return shared.copy();
        } finally {
            shared.clear();
            draft.clear();
        }
    }

    public static byte[] deriveSecret(Sm2PrivateKey privateKey, Sm2PublicKey peerPublicKey) {
        EcPoint shared = derivePoint(privateKey, peerPublicKey);
        byte[] secret = new byte[SECRET_SIZE];

        try {
            shared.x().toBytes(secret, 0);
            return secret;
        } finally {
            shared.clear();
        }
    }

    public static byte[] deriveSecret(Sm2PrivateKey privateKey, byte[] peerPublicKeyUncompressed) {
        if (peerPublicKeyUncompressed == null) {
            throw new GmSSLException("Invalid SM2 ECDH peer public key");
        }

        Sm2PublicKey peerPublicKey = Sm2Keys.decodePublicKeyUncompressed(peerPublicKeyUncompressed);
        return deriveSecret(privateKey, peerPublicKey);
    }

    public static int deriveSecret(
            Sm2PrivateKey privateKey,
            Sm2PublicKey peerPublicKey,
            byte[] out,
            int offset) {
        if (out == null || offset < 0 || out.length - offset < SECRET_SIZE) {
            throw new GmSSLException("Invalid SM2 ECDH output buffer");
        }

        EcPoint shared = derivePoint(privateKey, peerPublicKey);

        try {
            shared.x().toBytes(out, offset);
            return SECRET_SIZE;
        } finally {
            shared.clear();
        }
    }

    public static int deriveSecret(
            Sm2PrivateKey privateKey,
            byte[] peerPublicKeyUncompressed,
            byte[] out,
            int offset) {
        if (peerPublicKeyUncompressed == null) {
            throw new GmSSLException("Invalid SM2 ECDH peer public key");
        }

        Sm2PublicKey peerPublicKey = Sm2Keys.decodePublicKeyUncompressed(peerPublicKeyUncompressed);
        return deriveSecret(privateKey, peerPublicKey, out, offset);
    }
}
