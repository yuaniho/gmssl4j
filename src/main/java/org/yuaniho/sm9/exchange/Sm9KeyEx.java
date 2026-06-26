package org.yuaniho.sm9.exchange;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.SecureRandoms;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.sm3.Sm3Digest;
import org.yuaniho.sm3.Sm3Kdf;
import org.yuaniho.sm9.math.Fn;
import org.yuaniho.sm9.math.Fp12;
import org.yuaniho.sm9.math.G1Point;
import org.yuaniho.sm9.math.G2Point;
import org.yuaniho.sm9.math.Sm9Pairing;
import org.yuaniho.sm9.base.Sm9Encoding;
import org.yuaniho.sm9.base.Sm9Hash;

import java.security.SecureRandom;

public final class Sm9KeyEx {
    private static final byte RESPONDER_CONFIRM_PREFIX = (byte) 0x82;
    private static final byte INITIATOR_CONFIRM_PREFIX = (byte) 0x83;

    private Sm9KeyEx() {}

    public static Sm9KeyExContext createRequestContext(
            Sm9ExPrivateKey privateKey,
            byte[] selfId,
            byte[] peerId) {
        return createRequestContext(privateKey, selfId, peerId, SecureRandoms.getDefault());
    }

    public static Sm9KeyExContext createRequestContext(
            Sm9ExPrivateKey privateKey,
            byte[] selfId,
            byte[] peerId,
            SecureRandom random) {
        return begin(privateKey, selfId, peerId, random, true);
    }

    public static Sm9KeyExContext createResponseContext(
            Sm9ExPrivateKey privateKey,
            byte[] selfId,
            byte[] peerId) {
        return createResponseContext(privateKey, selfId, peerId, SecureRandoms.getDefault());
    }

    public static Sm9KeyExContext createResponseContext(
            Sm9ExPrivateKey privateKey,
            byte[] selfId,
            byte[] peerId,
            SecureRandom random) {
        return begin(privateKey, selfId, peerId, random, false);
    }

    public static Sm9KeyExResult finishRequest(
            Sm9KeyExContext context,
            G1Point peerEphemeralPublicKey,
            int keyLength) {
        return finish(context, peerEphemeralPublicKey, keyLength, true);
    }

    public static Sm9KeyExResult finishResponse(
            Sm9KeyExContext context,
            G1Point peerEphemeralPublicKey,
            int keyLength) {
        return finish(context, peerEphemeralPublicKey, keyLength, false);
    }

    private static Sm9KeyExContext begin(
            Sm9ExPrivateKey privateKey,
            byte[] selfId,
            byte[] peerId,
            SecureRandom random,
            boolean initiator) {
        if (privateKey == null || selfId == null || peerId == null || random == null) {
            throw new GmSSLException("Invalid SM9 key exchange begin input");
        }

        Sm9ExPublicKey publicKey = privateKey.publicKey();
        G1Point q = G1Point.GENERATOR
                .multiply(Sm9Hash.h1(peerId, Sm9Hash.HID_EXCH).toUint256())
                .add(publicKey.point());
        if (q.isInfinity()) {
            throw new GmSSLException("Invalid SM9 key exchange peer public point");
        }

        Fn r = Fn.random(random);
        G1Point rQ = q.multiply(r.toUint256());
        if (rQ.isInfinity()) {
            throw new GmSSLException("Invalid SM9 key exchange ephemeral public key");
        }

        return new Sm9KeyExContext(
                privateKey,
                publicKey,
                selfId,
                peerId,
                r.toUint256(),
                rQ,
                initiator);
    }

    private static Sm9KeyExResult finish(
            Sm9KeyExContext context,
            G1Point peerEphemeralPublicKey,
            int keyLength,
            boolean initiator) {
        if (context == null || peerEphemeralPublicKey == null) {
            throw new GmSSLException("Invalid SM9 key exchange finish input");
        }
        if (context.initiator() != initiator) {
            throw new GmSSLException("SM9 key exchange role mismatch");
        }
        if (keyLength <= 0) {
            throw new GmSSLException("Invalid SM9 key exchange key length");
        }
        if (peerEphemeralPublicKey.isInfinity() || !peerEphemeralPublicKey.isOnCurve()) {
            throw new GmSSLException("Invalid SM9 peer ephemeral public key");
        }

        G1Point rA = initiator ? context.ephemeralPublicKey() : peerEphemeralPublicKey;
        G1Point rB = initiator ? peerEphemeralPublicKey : context.ephemeralPublicKey();
        byte[] idA = initiator ? context.selfIdRef() : context.peerIdRef();
        byte[] idB = initiator ? context.peerIdRef() : context.selfIdRef();
        byte[] g1 = null;
        byte[] g2 = null;
        byte[] g3 = null;
        byte[] ra = null;
        byte[] rb = null;
        byte[] key = null;
        byte[] inner = null;

        try {
            Fp12[] values = pairingValues(context, peerEphemeralPublicKey, initiator);
            g1 = Sm9Encoding.fp12ToBytes(values[0]);
            g2 = Sm9Encoding.fp12ToBytes(values[1]);
            g3 = Sm9Encoding.fp12ToBytes(values[2]);
            ra = Sm9Encoding.g1ToBytes(rA);
            rb = Sm9Encoding.g1ToBytes(rB);
            key = deriveKey(idA, idB, ra, rb, g1, g2, g3, keyLength);
            if (Bytes.isAllZero(key)) {
                throw new GmSSLException("Invalid SM9 key exchange shared key");
            }

            inner = confirmationInner(g2, g3, idA, idB, ra, rb);
            byte[] responderConfirmation = confirmation(RESPONDER_CONFIRM_PREFIX, g1, inner);
            byte[] initiatorConfirmation = confirmation(INITIATOR_CONFIRM_PREFIX, g1, inner);

            try {
                if (initiator) {
                    return new Sm9KeyExResult(key, initiatorConfirmation, responderConfirmation);
                }
                return new Sm9KeyExResult(key, responderConfirmation, initiatorConfirmation);
            } finally {
                Bytes.clear(responderConfirmation);
                Bytes.clear(initiatorConfirmation);
            }
        } finally {
            Bytes.clear(g1);
            Bytes.clear(g2);
            Bytes.clear(g3);
            Bytes.clear(ra);
            Bytes.clear(rb);
            Bytes.clear(key);
            Bytes.clear(inner);
        }
    }

    private static Fp12[] pairingValues(
            Sm9KeyExContext context,
            G1Point peerEphemeralPublicKey,
            boolean initiator) {
        G2Point privatePoint = context.privateKey().point();
        Uint256 r = context.ephemeralPrivateKeyRef();
        Fp12 generatorPairing = context.publicKey().generatorPairing();

        Fp12 g1;
        Fp12 g2;
        Fp12 g3;
        if (initiator) {
            g1 = generatorPairing.pow(r);
            g2 = Sm9Pairing.pair(privatePoint, peerEphemeralPublicKey);
            g3 = g2.pow(r);
        } else {
            g1 = Sm9Pairing.pair(privatePoint, peerEphemeralPublicKey);
            g2 = generatorPairing.pow(r);
            g3 = g1.pow(r);
        }
        return new Fp12[] {g1, g2, g3};
    }

    private static byte[] deriveKey(
            byte[] idA,
            byte[] idB,
            byte[] ra,
            byte[] rb,
            byte[] g1,
            byte[] g2,
            byte[] g3,
            int keyLength) {
        int coordinateLength = Sm9Encoding.G1_UNCOMPRESSED_SIZE - 1;
        byte[] z = null;
        try {
            z = new byte[idA.length + idB.length + coordinateLength * 2
                    + g1.length + g2.length + g3.length];
            int offset = 0;
            System.arraycopy(idA, 0, z, offset, idA.length);
            offset += idA.length;
            System.arraycopy(idB, 0, z, offset, idB.length);
            offset += idB.length;
            System.arraycopy(ra, 1, z, offset, coordinateLength);
            offset += coordinateLength;
            System.arraycopy(rb, 1, z, offset, coordinateLength);
            offset += coordinateLength;
            System.arraycopy(g1, 0, z, offset, g1.length);
            offset += g1.length;
            System.arraycopy(g2, 0, z, offset, g2.length);
            offset += g2.length;
            System.arraycopy(g3, 0, z, offset, g3.length);
            return Sm3Kdf.derive(z, keyLength);
        } finally {
            Bytes.clear(z);
        }
    }

    private static byte[] confirmationInner(
            byte[] g2,
            byte[] g3,
            byte[] idA,
            byte[] idB,
            byte[] ra,
            byte[] rb) {
        Sm3Digest digest = new Sm3Digest();
        digest.update(g2);
        digest.update(g3);
        digest.update(idA);
        digest.update(idB);
        digest.update(ra, 1, Sm9Encoding.G1_UNCOMPRESSED_SIZE - 1);
        digest.update(rb, 1, Sm9Encoding.G1_UNCOMPRESSED_SIZE - 1);
        return digest.doFinal();
    }

    private static byte[] confirmation(byte prefix, byte[] g1, byte[] inner) {
        Sm3Digest digest = new Sm3Digest();
        digest.update(prefix);
        digest.update(g1);
        digest.update(inner);
        return digest.doFinal();
    }
}
