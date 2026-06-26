package org.yuaniho.sm2.cipher;

import org.yuaniho.sm2.curve.Sm2Precompute;
import org.yuaniho.sm2.key.Sm2PrivateKey;
import org.yuaniho.sm2.key.Sm2PublicKey;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.ec.EcDraft;
import org.yuaniho.crypto.ec.EcMath;
import org.yuaniho.crypto.ec.EcPoint;
import org.yuaniho.crypto.ec.EcPointUtil;
import org.yuaniho.crypto.ec.EcPrecomputeTable;
import org.yuaniho.crypto.math.LIRandom;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.crypto.time.LIConstantTime;
import org.yuaniho.sm3.Sm3Digest;
import org.yuaniho.sm3.Sm3Kdf;

import java.security.SecureRandom;

final class Sm2CipherCoreUtil {
    private Sm2CipherCoreUtil() {}

    static byte[] encrypt(
            Sm2PublicKey publicKey,
            byte[] plaintext,
            Sm2CipherTextFormat format,
            SecureRandom random) {
        checkEncryptInput(publicKey, plaintext, random);
        if (format == null) {
            throw new GmSSLException("Invalid SM2 encrypt input");
        }

        EcCurve curve = publicKey.curve();
        EcDraft draft = new EcDraft();
        EcPrecomputeTable publicKeyTable = publicKey.precomputeTable();

        Uint256 k = Uint256.zero();
        EcPoint c1 = EcPoint.infinity();
        EcPoint shared = EcPoint.infinity();
        byte[] z = new byte[Uint256.BYTE_SIZE * 2];
        byte[] c3 = null;
        byte[] output = new byte[EcPointUtil.UNCOMPRESSED_SIZE + Sm3Digest.DIGEST_SIZE + plaintext.length];

        int c2Offset = Sm2CiphertextUtil.c2Offset(0, plaintext.length, format);
        int c3Offset = Sm2CiphertextUtil.c3Offset(0, plaintext.length, format);

        while (true) {
            LIRandom.nonZeroOrderElement(curve.order(), k, random);

            Sm2Precompute.generatorMultiply(curve, k, c1, draft);
            EcMath.toAffine(curve, c1, draft);

            EcMath.fixedWindowMultiply(curve, publicKeyTable, k, shared, draft);
            if (shared.isInfinity()) {
                continue;
            }

            EcMath.toAffine(curve, shared, draft);
            coordinateBytes(shared, z);

            try {
                if (kdfXor(z, plaintext, 0, output, c2Offset, plaintext.length) == 0) {
                    Bytes.clear(output);
                    continue;
                }

                EcPointUtil.encodeUncompressed(curve, c1, output, 0, draft);
                c3 = digestC3(shared, plaintext);
                System.arraycopy(c3, 0, output, c3Offset, c3.length);
                return output;
            } finally {
                Bytes.clear(z);
                Bytes.clear(c3);
            }
        }
    }

    static Sm2Ciphertext encrypt(Sm2PublicKey publicKey, byte[] plaintext, SecureRandom random) {
        checkEncryptInput(publicKey, plaintext, random);

        EcCurve curve = publicKey.curve();
        EcDraft draft = new EcDraft();
        EcPrecomputeTable publicKeyTable = publicKey.precomputeTable();

        Uint256 k = Uint256.zero();
        EcPoint c1 = EcPoint.infinity();
        EcPoint shared = EcPoint.infinity();
        byte[] z = new byte[Uint256.BYTE_SIZE * 2];
        byte[] c2 = new byte[plaintext.length];

        while (true) {
            LIRandom.nonZeroOrderElement(curve.order(), k, random);

            Sm2Precompute.generatorMultiply(curve, k, c1, draft);
            EcMath.toAffine(curve, c1, draft);

            EcMath.fixedWindowMultiply(curve, publicKeyTable, k, shared, draft);
            if (shared.isInfinity()) {
                continue;
            }

            EcMath.toAffine(curve, shared, draft);
            coordinateBytes(shared, z);

            try {
                if (kdfXor(z, plaintext, 0, c2, 0, plaintext.length) == 0) {
                    Bytes.clear(c2);
                    continue;
                }

                byte[] c3 = digestC3(shared, plaintext);
                return Sm2Ciphertext.trusted(curve, c1, c2, c3);
            } finally {
                Bytes.clear(z);
            }
        }
    }

    static byte[] decrypt(
            Sm2PrivateKey privateKey,
            Sm2Ciphertext ciphertext) {
        if (privateKey == null || ciphertext == null) {
            throw new GmSSLException("Invalid SM2 decrypt input");
        }
        if (!privateKey.curve().name().equals(ciphertext.curve().name())) {
            throw new GmSSLException("SM2 ciphertext curve mismatch");
        }

        return decrypt(
                privateKey,
                ciphertext.curve(),
                ciphertext.c1Ref(),
                ciphertext.c2Ref(),
                0,
                ciphertext.c2Ref().length,
                ciphertext.c3Ref(),
                0);
    }

    static byte[] decrypt(
            Sm2PrivateKey privateKey,
            Sm2CiphertextView ciphertext) {
        return decrypt(
                privateKey,
                ciphertext.curve(),
                ciphertext.c1(),
                ciphertext.c2().data(),
                ciphertext.c2().offset(),
                ciphertext.c2().length(),
                ciphertext.c3().data(),
                ciphertext.c3().offset());
    }

    private static byte[] decrypt(
            Sm2PrivateKey privateKey,
            EcCurve curve,
            EcPoint c1,
            byte[] c2,
            int c2Offset,
            int c2Length,
            byte[] c3,
            int c3Offset) {
        Bytes.checkRange(c2, c2Offset, c2Length);
        Bytes.checkRange(c3, c3Offset, Sm3Digest.DIGEST_SIZE);

        EcDraft draft = new EcDraft();
        EcPoint shared = EcPoint.infinity();
        EcMath.scalarMultiply(curve, c1, privateKey.valueRef(), shared, draft);
        if (shared.isInfinity()) {
            throw new GmSSLException("Invalid SM2 shared point");
        }
        EcMath.toAffine(curve, shared, draft);

        byte[] z = new byte[Uint256.BYTE_SIZE * 2];
        coordinateBytes(shared, z);
        byte[] t = null;
        try {
            t = Sm3Kdf.derive(z, c2Length);
            if (Bytes.isAllZero(t)) {
                throw new GmSSLException("Invalid SM2 KDF output");
            }
            byte[] plaintext = new byte[c2Length];
            xor(c2, c2Offset, t, 0, plaintext, 0, c2Length);
            byte[] expected = digestC3(shared, plaintext);
            try {
                if (!LIConstantTime.equals(expected, 0, c3, c3Offset, Sm3Digest.DIGEST_SIZE)) {
                    Bytes.clear(plaintext);
                    throw new GmSSLException("Invalid SM2 ciphertext digest");
                }
                return plaintext;
            } finally {
                Bytes.clear(expected);
            }
        } finally {
            Bytes.clear(z);
            Bytes.clear(t);
        }
    }

    private static void checkEncryptInput(
            Sm2PublicKey publicKey,
            byte[] plaintext,
            SecureRandom random) {
        if (publicKey == null || plaintext == null || random == null) {
            throw new GmSSLException("Invalid SM2 encrypt input");
        }
        if (plaintext.length == 0) {
            throw new GmSSLException("SM2 plaintext must not be empty");
        }
    }

    private static void coordinateBytes(EcPoint point, byte[] out) {
        point.x().toBytes(out, 0);
        point.y().toBytes(out, Uint256.BYTE_SIZE);
    }

    private static byte[] digestC3(EcPoint shared, byte[] plaintext) {
        byte[] coordinate = new byte[Uint256.BYTE_SIZE];
        try {
            Sm3Digest digest = new Sm3Digest();
            shared.x().toBytes(coordinate, 0);
            digest.update(coordinate);
            digest.update(plaintext);
            shared.y().toBytes(coordinate, 0);
            digest.update(coordinate);
            return digest.doFinal();
        } finally {
            Bytes.clear(coordinate);
        }
    }

    private static void xor(
            byte[] left,
            int leftOffset,
            byte[] right,
            int rightOffset,
            byte[] out,
            int outOffset,
            int length) {
        for (int i = 0; i < length; i++) {
            out[outOffset + i] = (byte) (left[leftOffset + i] ^ right[rightOffset + i]);
        }
    }

    private static int kdfXor(
            byte[] z,
            byte[] input,
            int inputOffset,
            byte[] output,
            int outputOffset,
            int length) {
        Bytes.checkRange(z, 0, z.length);
        Bytes.checkRange(input, inputOffset, length);
        Bytes.checkRange(output, outputOffset, length);

        byte[] counter = new byte[4];
        byte[] hash = new byte[Sm3Digest.DIGEST_SIZE];
        Sm3Digest base = new Sm3Digest();
        Sm3Digest digest = new Sm3Digest();
        base.update(z);

        int offset = 0;
        int count = 1;
        int nonZero = 0;

        try {
            while (offset < length) {
                putUint32(counter, count++);
                digest.copyStateFrom(base);
                digest.update(counter);
                digest.doFinal(hash, 0);

                int block = Math.min(hash.length, length - offset);
                for (int i = 0; i < block; i++) {
                    byte b = hash[i];
                    nonZero |= b & 0xff;
                    output[outputOffset + offset + i] = (byte) (input[inputOffset + offset + i] ^ b);
                }
                offset += block;
            }

            return nonZero;
        } finally {
            Bytes.clear(counter);
            Bytes.clear(hash);
        }
    }

    private static void putUint32(byte[] out, int value) {
        out[0] = (byte) (value >>> 24);
        out[1] = (byte) (value >>> 16);
        out[2] = (byte) (value >>> 8);
        out[3] = (byte) value;
    }
}
