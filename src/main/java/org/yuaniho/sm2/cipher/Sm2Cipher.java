package org.yuaniho.sm2.cipher;

import org.yuaniho.sm2.curve.Sm2Curve;
import org.yuaniho.sm2.key.Sm2PrivateKey;
import org.yuaniho.sm2.key.Sm2PublicKey;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.Base64Util;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.Hex;
import org.yuaniho.core.SecureRandoms;
import org.yuaniho.crypto.ec.EcCurve;

import java.security.SecureRandom;

public final class Sm2Cipher {
    private Sm2Cipher() {}

    public static byte[] encodeC1C3C2(Sm2Ciphertext ciphertext) {
        return encode(ciphertext, Sm2CipherTextFormat.C1C3C2);
    }

    public static byte[] encodeC1C2C3(Sm2Ciphertext ciphertext) {
        return encode(ciphertext, Sm2CipherTextFormat.C1C2C3);
    }

    public static String encodeHex(Sm2Ciphertext ciphertext, Sm2CipherTextFormat format) {
        return Hex.encode(encode(ciphertext, format));
    }

    public static Sm2Ciphertext decodeHex(String hex, Sm2CipherTextFormat format) {
        return decode(Sm2Curve.curve(), Hex.decode(hex), format);
    }

    public static Sm2Ciphertext decodeHex(EcCurve curve, String hex, Sm2CipherTextFormat format) {
        return decode(curve, Hex.decode(hex), format);
    }

    public static String encodeBase64(Sm2Ciphertext ciphertext, Sm2CipherTextFormat format) {
        return Base64Util.encode(encode(ciphertext, format));
    }

    public static Sm2Ciphertext decodeBase64(String base64, Sm2CipherTextFormat format) {
        return decode(Sm2Curve.curve(), Base64Util.decode(base64), format);
    }

    public static Sm2Ciphertext decodeBase64(EcCurve curve, String base64, Sm2CipherTextFormat format) {
        return decode(curve, Base64Util.decode(base64), format);
    }

    public static int encodedDerSize(Sm2Ciphertext ciphertext) {
        return Sm2CiphertextUtil.encodedDerSize(ciphertext);
    }

    public static byte[] encodeDer(Sm2Ciphertext ciphertext) {
        return Sm2CiphertextUtil.encodeDer(ciphertext);
    }

    public static String encodeDerHex(Sm2Ciphertext ciphertext) {
        return Hex.encode(encodeDer(ciphertext));
    }

    public static Sm2Ciphertext decodeDerHex(String hex) {
        return decodeDer(Hex.decode(hex));
    }

    public static Sm2Ciphertext decodeDerHex(EcCurve curve, String hex) {
        return decodeDer(curve, Hex.decode(hex));
    }

    public static String encodeDerBase64(Sm2Ciphertext ciphertext) {
        return Base64Util.encode(encodeDer(ciphertext));
    }

    public static Sm2Ciphertext decodeDerBase64(String base64) {
        return decodeDer(Base64Util.decode(base64));
    }

    public static Sm2Ciphertext decodeDerBase64(EcCurve curve, String base64) {
        return decodeDer(curve, Base64Util.decode(base64));
    }

    public static int encodeDer(Sm2Ciphertext ciphertext, byte[] output, int offset) {
        return Sm2CiphertextUtil.encodeDer(ciphertext, output, offset);
    }

    public static Sm2Ciphertext decodeDer(byte[] input) {
        return Sm2CiphertextUtil.decodeDer(input);
    }

    public static Sm2Ciphertext decodeDer(EcCurve curve, byte[] input) {
        return Sm2CiphertextUtil.decodeDer(curve, input);
    }

    public static Sm2Ciphertext decodeDer(EcCurve curve, byte[] input, int offset, int length) {
        return Sm2CiphertextUtil.decodeDer(curve, input, offset, length);
    }

    public static byte[] encode(Sm2Ciphertext ciphertext, Sm2CipherTextFormat format) {
        return Sm2CiphertextUtil.encode(ciphertext, format);
    }

    public static int encode(Sm2Ciphertext ciphertext, Sm2CipherTextFormat format, byte[] output, int offset) {
        return Sm2CiphertextUtil.encode(ciphertext, format, output, offset);
    }

    public static Sm2Ciphertext decodeC1C3C2(byte[] input) {
        return Sm2CiphertextUtil.decodeC1C3C2(input);
    }

    public static Sm2Ciphertext decodeC1C2C3(byte[] input) {
        return Sm2CiphertextUtil.decodeC1C2C3(input);
    }

    public static Sm2Ciphertext decode(EcCurve curve, byte[] input, Sm2CipherTextFormat format) {
        return Sm2CiphertextUtil.decode(curve, input, format);
    }

    public static Sm2Ciphertext decode(EcCurve curve, byte[] input, int offset, int length, Sm2CipherTextFormat format) {
        return Sm2CiphertextUtil.decode(curve, input, offset, length, format);
    }

    public static byte[] encryptToDer(Sm2PublicKey publicKey, byte[] plaintext) {
        return encryptToDer(publicKey, plaintext, SecureRandoms.getDefault());
    }

    public static byte[] encryptToDer(Sm2PublicKey publicKey, byte[] plaintext, SecureRandom random) {
        return encodeDer(encrypt(publicKey, plaintext, random));
    }

    public static String encryptToDerHex(Sm2PublicKey publicKey, byte[] plaintext) {
        return Hex.encode(encryptToDer(publicKey, plaintext));
    }

    public static String encryptToDerHex(Sm2PublicKey publicKey, byte[] plaintext, SecureRandom random) {
        return Hex.encode(encryptToDer(publicKey, plaintext, random));
    }

    public static String encryptToDerBase64(Sm2PublicKey publicKey, byte[] plaintext) {
        return Base64Util.encode(encryptToDer(publicKey, plaintext));
    }

    public static String encryptToDerBase64(Sm2PublicKey publicKey, byte[] plaintext, SecureRandom random) {
        return Base64Util.encode(encryptToDer(publicKey, plaintext, random));
    }

    public static String encryptToHex(Sm2PublicKey publicKey, byte[] plaintext, Sm2CipherTextFormat format) {
        return Hex.encode(encrypt(publicKey, plaintext, format, SecureRandoms.getDefault()));
    }

    public static String encryptToHex(
            Sm2PublicKey publicKey,
            byte[] plaintext,
            Sm2CipherTextFormat format,
            SecureRandom random) {
        return Hex.encode(encrypt(publicKey, plaintext, format, random));
    }

    public static String encryptToBase64(Sm2PublicKey publicKey, byte[] plaintext, Sm2CipherTextFormat format) {
        return Base64Util.encode(encrypt(publicKey, plaintext, format, SecureRandoms.getDefault()));
    }

    public static String encryptToBase64(
            Sm2PublicKey publicKey,
            byte[] plaintext,
            Sm2CipherTextFormat format,
            SecureRandom random) {
        return Base64Util.encode(encrypt(publicKey, plaintext, format, random));
    }

    public static byte[] decryptFromDer(Sm2PrivateKey privateKey, byte[] der) {
        if (der == null) {
            throw new GmSSLException("Null SM2 ciphertext DER encoding");
        }
        return decryptFromDer(privateKey, der, 0, der.length);
    }

    public static byte[] decryptFromDer(Sm2PrivateKey privateKey, byte[] der, int offset, int length) {
        if (privateKey == null) {
            throw new GmSSLException("Null SM2 private key");
        }

        return decryptDer(privateKey, privateKey.curve(), der, offset, length);
    }

    public static byte[] decryptFromDerHex(Sm2PrivateKey privateKey, String hex) {
        byte[] der = Hex.decode(hex);
        try {
            return decryptFromDer(privateKey, der);
        } finally {
            Bytes.clear(der);
        }
    }

    public static byte[] decryptFromDerBase64(Sm2PrivateKey privateKey, String base64) {
        byte[] der = Base64Util.decode(base64);
        try {
            return decryptFromDer(privateKey, der);
        } finally {
            Bytes.clear(der);
        }
    }

    public static byte[] decryptFromHex(
            Sm2PrivateKey privateKey,
            String hex,
            Sm2CipherTextFormat format) {
        if (privateKey == null) {
            throw new GmSSLException("Null SM2 private key");
        }
        byte[] encoded = Hex.decode(hex);
        try {
            return decrypt(privateKey, privateKey.curve(), encoded, 0, encoded.length, format);
        } finally {
            Bytes.clear(encoded);
        }
    }

    public static byte[] decryptFromBase64(
            Sm2PrivateKey privateKey,
            String base64,
            Sm2CipherTextFormat format) {
        if (privateKey == null) {
            throw new GmSSLException("Null SM2 private key");
        }
        byte[] encoded = Base64Util.decode(base64);
        try {
            return decrypt(privateKey, privateKey.curve(), encoded, 0, encoded.length, format);
        } finally {
            Bytes.clear(encoded);
        }
    }

    public static byte[] encrypt(
            Sm2PublicKey publicKey,
            byte[] plaintext,
            Sm2CipherTextFormat format,
            SecureRandom random) {
        return Sm2CipherCoreUtil.encrypt(publicKey, plaintext, format, random);
    }

    public static Sm2Ciphertext encrypt(Sm2PublicKey publicKey, byte[] plaintext) {
        return encrypt(publicKey, plaintext, SecureRandoms.getDefault());
    }

    public static Sm2Ciphertext encrypt(Sm2PublicKey publicKey, byte[] plaintext, SecureRandom random) {
        return Sm2CipherCoreUtil.encrypt(publicKey, plaintext, random);
    }

    public static byte[] decrypt(Sm2PrivateKey privateKey, Sm2Ciphertext ciphertext) {
        return Sm2CipherCoreUtil.decrypt(privateKey, ciphertext);
    }

    private static byte[] decrypt(
            Sm2PrivateKey privateKey,
            EcCurve curve,
            byte[] input,
            int offset,
            int length,
            Sm2CipherTextFormat format) {
        Sm2CiphertextView ciphertext = Sm2CiphertextUtil.read(curve, input, offset, length, format);

        return Sm2CipherCoreUtil.decrypt(privateKey, ciphertext);
    }

    private static byte[] decryptDer(Sm2PrivateKey privateKey, EcCurve curve, byte[] input, int offset, int length) {
        Sm2CiphertextView ciphertext = Sm2CiphertextUtil.readDer(curve, input, offset, length);

        return Sm2CipherCoreUtil.decrypt(privateKey, ciphertext);
    }

}
