package org.yuaniho.sm2.exchange;

import org.yuaniho.sm2.curve.Sm2Precompute;
import org.yuaniho.sm2.key.Sm2Keys;
import org.yuaniho.sm2.key.Sm2PrivateKey;
import org.yuaniho.sm2.key.Sm2PublicKey;
import org.yuaniho.sm2.sign.Sm2ZA;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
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
import org.yuaniho.sm3.Sm3Kdf;

import java.security.SecureRandom;

public final class Sm2KeyEx {
    private static final byte[] RESPONDER_CONFIRM_PREFIX = {0x02};
    private static final byte[] INITIATOR_CONFIRM_PREFIX = {0x03};

    private Sm2KeyEx() {}

    public static Sm2KeyExContext createRequestContext(Sm2PrivateKey privateKey) {
        return createRequestContext(privateKey, Sm2ZA.defaultUserId(), SecureRandoms.getDefault());
    }

    public static Sm2KeyExContext createRequestContext(Sm2PrivateKey privateKey, byte[] userId) {
        return createRequestContext(privateKey, userId, SecureRandoms.getDefault());
    }

    public static Sm2KeyExContext createRequestContext(
            Sm2PrivateKey privateKey,
            Sm2PublicKey publicKey,
            byte[] userId) {
        return createRequestContext(privateKey, publicKey, userId, SecureRandoms.getDefault());
    }

    public static Sm2KeyExContext createRequestContext(
            Sm2PrivateKey privateKey,
            byte[] userId,
            SecureRandom random) {
        return begin(privateKey, userId, random, true);
    }

    public static Sm2KeyExContext createRequestContext(
            Sm2PrivateKey privateKey,
            Sm2PublicKey publicKey,
            byte[] userId,
            SecureRandom random) {
        return begin(privateKey, publicKey, userId, random, true);
    }

    public static Sm2KeyExContext createResponseContext(Sm2PrivateKey privateKey) {
        return createResponseContext(privateKey, Sm2ZA.defaultUserId(), SecureRandoms.getDefault());
    }

    public static Sm2KeyExContext createResponseContext(Sm2PrivateKey privateKey, byte[] userId) {
        return createResponseContext(privateKey, userId, SecureRandoms.getDefault());
    }

    public static Sm2KeyExContext createResponseContext(
            Sm2PrivateKey privateKey,
            Sm2PublicKey publicKey,
            byte[] userId) {
        return createResponseContext(privateKey, publicKey, userId, SecureRandoms.getDefault());
    }

    public static Sm2KeyExContext createResponseContext(
            Sm2PrivateKey privateKey,
            byte[] userId,
            SecureRandom random) {
        return begin(privateKey, userId, random, false);
    }

    public static Sm2KeyExContext createResponseContext(
            Sm2PrivateKey privateKey,
            Sm2PublicKey publicKey,
            byte[] userId,
            SecureRandom random) {
        return begin(privateKey, publicKey, userId, random, false);
    }

    public static Sm2KeyExResult finishRequest(
            Sm2KeyExContext context,
            Sm2PublicKey peerPublicKey,
            EcPoint peerEphemeralPublicKey,
            byte[] peerUserId,
            int keyLength) {
        return finish(context, peerPublicKey, peerEphemeralPublicKey, peerUserId, keyLength, true);
    }

    public static Sm2KeyExResult finishResponse(
            Sm2KeyExContext context,
            Sm2PublicKey peerPublicKey,
            EcPoint peerEphemeralPublicKey,
            byte[] peerUserId,
            int keyLength) {
        return finish(context, peerPublicKey, peerEphemeralPublicKey, peerUserId, keyLength, false);
    }

    private static Sm2KeyExContext begin(
            Sm2PrivateKey privateKey,
            byte[] userId,
            SecureRandom random,
            boolean initiator) {
        if (privateKey == null || userId == null || random == null) {
            throw new GmSSLException("Invalid SM2 key exchange begin input");
        }
        return begin(privateKey, Sm2Keys.publicKeyFromPrivate(privateKey), userId, random, initiator);
    }

    private static Sm2KeyExContext begin(
            Sm2PrivateKey privateKey,
            Sm2PublicKey publicKey,
            byte[] userId,
            SecureRandom random,
            boolean initiator) {
        if (privateKey == null || publicKey == null || userId == null || random == null) {
            throw new GmSSLException("Invalid SM2 key exchange begin input");
        }
        if (!privateKey.curve().name().equals(publicKey.curve().name())) {
            throw new GmSSLException("SM2 key exchange curve mismatch");
        }

        EcCurve curve = privateKey.curve();
        Uint256 r = Uint256.zero();
        EcPoint rG = EcPoint.infinity();
        EcDraft draft = new EcDraft();

        LIRandom.nonZeroOrderElement(curve.order(), r, random);
        Sm2Precompute.generatorMultiply(curve, r, rG, draft);
        EcMath.toAffine(curve, rG, draft);

        return new Sm2KeyExContext(
                privateKey,
                publicKey,
                userId,
                r,
                rG,
                initiator);
    }

    private static Sm2KeyExResult finish(
            Sm2KeyExContext context,
            Sm2PublicKey peerPublicKey,
            EcPoint peerEphemeralPublicKey,
            byte[] peerUserId,
            int keyLength,
            boolean initiator) {
        if (context == null || peerPublicKey == null || peerEphemeralPublicKey == null || peerUserId == null) {
            throw new GmSSLException("Invalid SM2 key exchange finish input");
        }
        if (context.initiator() != initiator) {
            throw new GmSSLException("SM2 key exchange role mismatch");
        }
        if (keyLength <= 0) {
            throw new GmSSLException("Invalid SM2 key exchange key length");
        }

        EcCurve curve = context.privateKey().curve();
        if (!curve.name().equals(peerPublicKey.curve().name())) {
            throw new GmSSLException("SM2 key exchange curve mismatch");
        }

        EcDraft ecDraft = new EcDraft();
        if (!EcMath.isValidPublicPoint(curve, peerEphemeralPublicKey, ecDraft)) {
            throw new GmSSLException("Invalid SM2 peer ephemeral public key");
        }

        EcPoint shared = computeSharedPoint(curve, context, peerPublicKey, peerEphemeralPublicKey, ecDraft);
        byte[] za = null;
        byte[] zb = null;
        byte[] kdfInput = null;
        byte[] key = null;
        byte[] inner = null;

        try {
            if (initiator) {
                za = Sm2ZA.compute(context.publicKey(), context.userIdRef());
                zb = Sm2ZA.compute(peerPublicKey, peerUserId);
            } else {
                za = Sm2ZA.compute(peerPublicKey, peerUserId);
                zb = Sm2ZA.compute(context.publicKey(), context.userIdRef());
            }

            kdfInput = kdfInput(shared, za, zb);
            key = Sm3Kdf.derive(kdfInput, keyLength);
            inner = confirmationInner(context, peerEphemeralPublicKey, za, zb, shared, initiator);

            byte[] responderConfirmation = confirmation((byte) 0x02, shared, inner);
            byte[] initiatorConfirmation = confirmation((byte) 0x03, shared, inner);

            try {
                if (initiator) {
                    return new Sm2KeyExResult(key, initiatorConfirmation, responderConfirmation);
                }
                return new Sm2KeyExResult(key, responderConfirmation, initiatorConfirmation);
            } finally {
                Bytes.clear(responderConfirmation);
                Bytes.clear(initiatorConfirmation);
            }
        } finally {
            Bytes.clear(za);
            Bytes.clear(zb);
            Bytes.clear(kdfInput);
            Bytes.clear(key);
            Bytes.clear(inner);
        }
    }

    private static EcPoint computeSharedPoint(
            EcCurve curve,
            Sm2KeyExContext context,
            Sm2PublicKey peerPublicKey,
            EcPoint peerEphemeralPublicKey,
            EcDraft ecDraft) {
        OrderMod n = curve.order();
        ModDraft modDraft = new ModDraft();
        Uint256 xSelf = xBar(curve, context.ephemeralPublicKeyRef().x());
        Uint256 xPeer = xBar(curve, peerEphemeralPublicKey.x());
        Uint256 xSelfR = Uint256.zero();
        Uint256 t = context.privateKey().valueRef().copy();
        EcPoint peerEphemeralPart = EcPoint.infinity();
        EcPoint peerCombined = EcPoint.infinity();
        EcPoint shared = EcPoint.infinity();

        try {
            n.multiply(xSelf, context.ephemeralPrivateKeyRef(), xSelfR, modDraft);
            n.add(t, xSelfR, modDraft);

            EcMath.scalarMultiply(curve, peerEphemeralPublicKey, xPeer, peerEphemeralPart, ecDraft);
            EcMath.add(curve, peerPublicKey.pointRef(), peerEphemeralPart, peerCombined, ecDraft);
            if (peerCombined.isInfinity()) {
                throw new GmSSLException("Invalid SM2 peer key exchange point");
            }

            EcMath.scalarMultiply(curve, peerCombined, t, shared, ecDraft);
            if (shared.isInfinity()) {
                throw new GmSSLException("Invalid SM2 key exchange shared point");
            }
            EcMath.toAffine(curve, shared, ecDraft);
            return shared;
        } finally {
            xSelf.clear();
            xPeer.clear();
            xSelfR.clear();
            t.clear();
            peerEphemeralPart.clear();
            peerCombined.clear();
        }
    }

    private static byte[] kdfInput(EcPoint shared, byte[] za, byte[] zb) {
        byte[] input = new byte[Uint256.BYTE_SIZE * 2 + za.length + zb.length];
        shared.x().toBytes(input, 0);
        shared.y().toBytes(input, Uint256.BYTE_SIZE);
        System.arraycopy(za, 0, input, Uint256.BYTE_SIZE * 2, za.length);
        System.arraycopy(zb, 0, input, Uint256.BYTE_SIZE * 2 + za.length, zb.length);
        return input;
    }

    private static byte[] confirmationInner(
            Sm2KeyExContext context,
            EcPoint peerEphemeralPublicKey,
            byte[] za,
            byte[] zb,
            EcPoint shared,
            boolean initiator) {
        EcPoint rA = initiator ? context.ephemeralPublicKeyRef() : peerEphemeralPublicKey;
        EcPoint rB = initiator ? peerEphemeralPublicKey : context.ephemeralPublicKeyRef();
        byte[] coordinate = new byte[Uint256.BYTE_SIZE];

        try {
            Sm3Digest digest = new Sm3Digest();
            shared.x().toBytes(coordinate, 0);
            digest.update(coordinate);
            digest.update(za);
            digest.update(zb);
            rA.x().toBytes(coordinate, 0);
            digest.update(coordinate);
            rA.y().toBytes(coordinate, 0);
            digest.update(coordinate);
            rB.x().toBytes(coordinate, 0);
            digest.update(coordinate);
            rB.y().toBytes(coordinate, 0);
            digest.update(coordinate);
            return digest.doFinal();
        } finally {
            Bytes.clear(coordinate);
        }
    }

    private static byte[] confirmation(byte prefix, EcPoint shared, byte[] inner) {
        byte[] coordinate = new byte[Uint256.BYTE_SIZE];
        Sm3Digest digest = new Sm3Digest();
        try {
            digest.update(prefix == 0x02 ? RESPONDER_CONFIRM_PREFIX : INITIATOR_CONFIRM_PREFIX);
            shared.y().toBytes(coordinate, 0);
            digest.update(coordinate);
            digest.update(inner);
            return digest.doFinal();
        } finally {
            Bytes.clear(coordinate);
        }
    }

    private static Uint256 xBar(EcCurve curve, Uint256 x) {
        Uint256 order = curve.n();
        try {
            int w = ((order.bitLength() + 1) >>> 1) - 1;
            long l0 = lowLimb(x, 0, w);
            long l1 = lowLimb(x, 1, w);
            long l2 = lowLimb(x, 2, w);
            long l3 = lowLimb(x, 3, w);

            int limb = w >>> 6;
            long bit = 1L << (w & 63);
            return switch (limb) {
                case 0 -> Uint256.of(l0 | bit, l1, l2, l3);
                case 1 -> Uint256.of(l0, l1 | bit, l2, l3);
                case 2 -> Uint256.of(l0, l1, l2 | bit, l3);
                case 3 -> Uint256.of(l0, l1, l2, l3 | bit);
                default -> Uint256.of(l0, l1, l2, l3);
            };
        } finally {
            order.clear();
        }
    }

    private static long lowLimb(Uint256 x, int limb, int bits) {
        int start = limb << 6;
        if (bits >= start + Long.SIZE) {
            return x.limb(limb);
        }
        if (bits <= start) {
            return 0L;
        }

        return x.limb(limb) & ((1L << (bits - start)) - 1L);
    }
}
