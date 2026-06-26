package org.yuaniho.sm9.cipher;

import org.yuaniho.core.Base64Util;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.ConstantTime;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.Hex;
import org.yuaniho.core.SecureRandoms;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.sm3.Sm3Hmac;
import org.yuaniho.sm3.Sm3Kdf;
import org.yuaniho.sm9.math.Fn;
import org.yuaniho.sm9.math.G1Point;
import org.yuaniho.sm9.math.Sm9Pairing;
import org.yuaniho.sm9.base.Sm9Encoding;
import org.yuaniho.sm9.base.Sm9Hash;

import java.security.SecureRandom;

public final class Sm9Cipher {
    private Sm9Cipher() {}

    public static int encodedRawSize(Sm9Ciphertext ciphertext) {
        return Sm9CiphertextUtil.encodedRawSize(ciphertext);
    }

    public static byte[] encodeRaw(Sm9Ciphertext ciphertext) {
        return Sm9CiphertextUtil.encodeRaw(ciphertext);
    }

    public static int encodeRaw(Sm9Ciphertext ciphertext, byte[] output, int offset) {
        return Sm9CiphertextUtil.encodeRaw(ciphertext, output, offset);
    }

    public static Sm9Ciphertext decodeRaw(byte[] input) {
        return Sm9CiphertextUtil.decodeRaw(input);
    }

    public static Sm9Ciphertext decodeRaw(byte[] input, int offset, int length) {
        return Sm9CiphertextUtil.decodeRaw(input, offset, length);
    }

    public static int encodedDerSize(Sm9Ciphertext ciphertext) {
        return Sm9CiphertextUtil.encodedDerSize(ciphertext);
    }

    public static byte[] encodeDer(Sm9Ciphertext ciphertext) {
        return Sm9CiphertextUtil.encodeDer(ciphertext);
    }

    public static int encodeDer(Sm9Ciphertext ciphertext, byte[] output, int offset) {
        return Sm9CiphertextUtil.encodeDer(ciphertext, output, offset);
    }

    public static Sm9Ciphertext decodeDer(byte[] input) {
        return Sm9CiphertextUtil.decodeDer(input);
    }

    public static Sm9Ciphertext decodeDer(byte[] input, int offset, int length) {
        return Sm9CiphertextUtil.decodeDer(input, offset, length);
    }

    public static String encodeDerHex(Sm9Ciphertext ciphertext) {
        return Hex.encode(encodeDer(ciphertext));
    }

    public static Sm9Ciphertext decodeDerHex(String hex) {
        return decodeDer(Hex.decode(hex));
    }

    public static String encodeDerBase64(Sm9Ciphertext ciphertext) {
        return Base64Util.encode(encodeDer(ciphertext));
    }

    public static Sm9Ciphertext decodeDerBase64(String base64) {
        return decodeDer(Base64Util.decode(base64));
    }

    public static Sm9Ciphertext encrypt(Sm9EncPublicKey publicKey, byte[] id, byte[] plaintext) {
        return encrypt(publicKey, id, plaintext, SecureRandoms.getDefault());
    }

    public static Sm9Ciphertext encrypt(
            Sm9EncPublicKey publicKey,
            byte[] id,
            byte[] plaintext,
            SecureRandom random) {
        if (publicKey == null || id == null || plaintext == null || random == null) {
            throw new GmSSLException("Invalid SM9 encrypt input");
        }

        byte[] key = null;
        byte[] c2 = new byte[plaintext.length];
        byte[] c3 = null;
        try {
            Sm9KemResult kem = kemEncrypt(publicKey, id, plaintext.length + Sm3Hmac.MAC_SIZE, random);
            key = kem.keyRef();
            Bytes.xor(key, 0, plaintext, 0, c2, 0, plaintext.length);
            c3 = hmac(key, plaintext.length, c2);
            return new Sm9Ciphertext(kem.point(), c3, c2);
        } finally {
            Bytes.clear(key);
            Bytes.clear(c3);
        }
    }

    public static byte[] decrypt(Sm9EncPrivateKey privateKey, byte[] id, Sm9Ciphertext ciphertext) {
        if (privateKey == null || id == null || ciphertext == null) {
            throw new GmSSLException("Invalid SM9 decrypt input");
        }

        byte[] key = null;
        byte[] mac = null;
        byte[] plaintext = new byte[ciphertext.c2Ref().length];
        try {
            key = kemDecrypt(privateKey, id, ciphertext.c1(), plaintext.length + Sm3Hmac.MAC_SIZE);
            mac = hmac(key, plaintext.length, ciphertext.c2Ref());
            if (!ConstantTime.equals(mac, ciphertext.c3Ref())) {
                throw new GmSSLException("Invalid SM9 ciphertext MAC");
            }
            Bytes.xor(key, 0, ciphertext.c2Ref(), 0, plaintext, 0, plaintext.length);
            return plaintext;
        } finally {
            Bytes.clear(key);
            Bytes.clear(mac);
        }
    }

    public static byte[] encryptToDer(Sm9EncPublicKey publicKey, byte[] id, byte[] plaintext) {
        return encryptToDer(publicKey, id, plaintext, SecureRandoms.getDefault());
    }

    public static byte[] encryptToDer(
            Sm9EncPublicKey publicKey,
            byte[] id,
            byte[] plaintext,
            SecureRandom random) {
        return Sm9CiphertextUtil.encodeDer(encrypt(publicKey, id, plaintext, random));
    }

    public static String encryptToDerHex(Sm9EncPublicKey publicKey, byte[] id, byte[] plaintext) {
        return Hex.encode(encryptToDer(publicKey, id, plaintext));
    }

    public static String encryptToDerHex(
            Sm9EncPublicKey publicKey,
            byte[] id,
            byte[] plaintext,
            SecureRandom random) {
        return Hex.encode(encryptToDer(publicKey, id, plaintext, random));
    }

    public static String encryptToDerBase64(Sm9EncPublicKey publicKey, byte[] id, byte[] plaintext) {
        return Base64Util.encode(encryptToDer(publicKey, id, plaintext));
    }

    public static String encryptToDerBase64(
            Sm9EncPublicKey publicKey,
            byte[] id,
            byte[] plaintext,
            SecureRandom random) {
        return Base64Util.encode(encryptToDer(publicKey, id, plaintext, random));
    }

    public static byte[] decryptFromDer(Sm9EncPrivateKey privateKey, byte[] id, byte[] der) {
        if (der == null) {
            throw new GmSSLException("Null SM9 ciphertext DER encoding");
        }
        return decryptFromDer(privateKey, id, der, 0, der.length);
    }

    public static byte[] decryptFromDer(
            Sm9EncPrivateKey privateKey,
            byte[] id,
            byte[] der,
            int offset,
            int length) {
        return decrypt(privateKey, id, Sm9CiphertextUtil.decodeDer(der, offset, length));
    }

    public static byte[] decryptFromDerHex(Sm9EncPrivateKey privateKey, byte[] id, String hex) {
        byte[] der = Hex.decode(hex);
        try {
            return decryptFromDer(privateKey, id, der);
        } finally {
            Bytes.clear(der);
        }
    }

    public static byte[] decryptFromDerBase64(Sm9EncPrivateKey privateKey, byte[] id, String base64) {
        byte[] der = Base64Util.decode(base64);
        try {
            return decryptFromDer(privateKey, id, der);
        } finally {
            Bytes.clear(der);
        }
    }

    public static byte[] encryptRaw(Sm9EncPublicKey publicKey, byte[] id, byte[] plaintext) {
        return Sm9CiphertextUtil.encodeRaw(encrypt(publicKey, id, plaintext));
    }

    public static byte[] encryptRaw(
            Sm9EncPublicKey publicKey,
            byte[] id,
            byte[] plaintext,
            SecureRandom random) {
        return Sm9CiphertextUtil.encodeRaw(encrypt(publicKey, id, plaintext, random));
    }

    public static byte[] decryptRaw(Sm9EncPrivateKey privateKey, byte[] id, byte[] rawCiphertext) {
        return decrypt(privateKey, id, Sm9CiphertextUtil.decodeRaw(rawCiphertext));
    }

    public static Sm9KemResult kemEncrypt(Sm9EncPublicKey publicKey, byte[] id, int keyLength) {
        return kemEncrypt(publicKey, id, keyLength, SecureRandoms.getDefault());
    }

    public static Sm9KemResult kemEncrypt(
            Sm9EncPublicKey publicKey,
            byte[] id,
            int keyLength,
            SecureRandom random) {
        if (publicKey == null || id == null || random == null || keyLength <= 0) {
            throw new GmSSLException("Invalid SM9 KEM encrypt input");
        }

        G1Point q = G1Point.GENERATOR.multiply(Sm9Hash.h1(id, Sm9Hash.HID_ENC).toUint256()).add(publicKey.point());
        if (q.isInfinity()) {
            throw new GmSSLException("Invalid SM9 KEM public point");
        }

        while (true) {
            Fn r = Fn.inRange(randomScalar(random));
            G1Point c = q.multiply(r.toUint256());
            byte[] w = Sm9Encoding.fp12ToBytes(publicKey.generatorPairing().pow(r.toUint256()));
            byte[] key = null;
            try {
                key = kdf(c, w, id, keyLength);
                if (!Bytes.isAllZero(key)) {
                    return new Sm9KemResult(key, c);
                }
            } finally {
                Bytes.clear(w);
                Bytes.clear(key);
            }
        }
    }

    public static byte[] kemDecrypt(Sm9EncPrivateKey privateKey, byte[] id, G1Point point, int keyLength) {
        if (privateKey == null || id == null || point == null || keyLength <= 0) {
            throw new GmSSLException("Invalid SM9 KEM decrypt input");
        }
        if (point.isInfinity() || !point.isOnCurve()) {
            throw new GmSSLException("Invalid SM9 KEM point");
        }

        byte[] w = null;
        byte[] key = null;
        try {
            w = Sm9Encoding.fp12ToBytes(Sm9Pairing.pair(privateKey.point(), point));
            key = kdf(point, w, id, keyLength);
            if (Bytes.isAllZero(key)) {
                throw new GmSSLException("Invalid SM9 KEM key");
            }
            byte[] result = key;
            key = null;
            return result;
        } finally {
            Bytes.clear(w);
            Bytes.clear(key);
        }
    }

    static boolean isValidScalar(Uint256 value) {
        return Fn.isValid(value);
    }

    static Uint256 randomScalar(SecureRandom random) {
        return Fn.random(random).toUint256();
    }

    private static byte[] kdf(G1Point c, byte[] w, byte[] id, int keyLength) {
        byte[] cbuf = Sm9Encoding.g1ToBytes(c);
        int coordinateLength = Sm9Encoding.G1_UNCOMPRESSED_SIZE - 1;
        byte[] z = new byte[coordinateLength + w.length + id.length];
        try {
            int offset = 0;
            System.arraycopy(cbuf, 1, z, offset, coordinateLength);
            offset += coordinateLength;
            System.arraycopy(w, 0, z, offset, w.length);
            offset += w.length;
            System.arraycopy(id, 0, z, offset, id.length);
            return Sm3Kdf.derive(z, keyLength);
        } finally {
            Bytes.clear(cbuf);
            Bytes.clear(z);
        }
    }

    private static byte[] hmac(byte[] key, int offset, byte[] input) {
        byte[] macKey = Bytes.copyOfRange(key, offset, Sm3Hmac.MAC_SIZE);
        try {
            Sm3Hmac hmac = new Sm3Hmac(macKey);
            hmac.update(input);
            return hmac.doFinal();
        } finally {
            Bytes.clear(macKey);
        }
    }
}
