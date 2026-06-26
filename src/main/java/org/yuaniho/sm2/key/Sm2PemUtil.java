package org.yuaniho.sm2.key;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.SecureRandoms;
import org.yuaniho.pem.PemUtil;
import org.yuaniho.pkcs.PrivateKeyEncryptedUtil;

import java.security.SecureRandom;

final class Sm2PemUtil {
    private Sm2PemUtil() {}

    static String encodePublicKeyPem(Sm2PublicKey publicKey) {
        return PemUtil.encode("PUBLIC KEY", Sm2PublicKeyUtil.encodePublicKeyX509(publicKey));
    }

    static Sm2PublicKey decodePublicKeyPem(String pem) {
        return Sm2PublicKeyUtil.decodePublicKeyX509(PemUtil.decode("PUBLIC KEY", pem));
    }

    static String encodePrivateKeyPem(Sm2PrivateKey privateKey) {
        return PemUtil.encode("PRIVATE KEY", Sm2PrivateKeyUtil.encodePrivateKeyPkcs8(privateKey));
    }

    static Sm2PrivateKey decodePrivateKeyPem(String pem) {
        return Sm2PrivateKeyUtil.decodePrivateKeyPkcs8(PemUtil.decode("PRIVATE KEY", pem));
    }

    static String encodePrivateKeySec1Pem(Sm2PrivateKey privateKey) {
        return PemUtil.encode("EC PRIVATE KEY", Sm2PrivateKeyUtil.encodePrivateKeySec1(privateKey));
    }

    static Sm2PrivateKey decodePrivateKeySec1Pem(String pem) {
        return Sm2PrivateKeyUtil.decodePrivateKeySec1(PemUtil.decode("EC PRIVATE KEY", pem));
    }

    static String encodeEncryptedPrivateKeyPem(Sm2PrivateKey privateKey, byte[] password) {
        return encodeEncryptedPrivateKeyPem(privateKey, password, SecureRandoms.getDefault());
    }

    static String encodeEncryptedPrivateKeyPem(
            Sm2PrivateKey privateKey,
            byte[] password,
            SecureRandom random) {
        byte[] privateKeyInfo = null;
        byte[] encryptedPrivateKeyInfo = null;

        try {
            privateKeyInfo = Sm2PrivateKeyUtil.encodePrivateKeyPkcs8(privateKey, true);
            encryptedPrivateKeyInfo = PrivateKeyEncryptedUtil.encrypt(
                    privateKeyInfo,
                    password,
                    random);

            return PemUtil.encode("ENCRYPTED PRIVATE KEY", encryptedPrivateKeyInfo);
        } finally {
            Bytes.clear(privateKeyInfo);
            Bytes.clear(encryptedPrivateKeyInfo);
        }
    }

    static Sm2PrivateKey decodeEncryptedPrivateKeyPem(String pem, byte[] password) {
        byte[] encryptedPrivateKeyInfo = null;
        byte[] privateKeyInfo = null;

        try {
            encryptedPrivateKeyInfo = PemUtil.decode("ENCRYPTED PRIVATE KEY", pem);
            privateKeyInfo = PrivateKeyEncryptedUtil.decrypt(encryptedPrivateKeyInfo, password);

            return Sm2PrivateKeyUtil.decodePrivateKeyPkcs8(privateKeyInfo);
        } finally {
            Bytes.clear(encryptedPrivateKeyInfo);
            Bytes.clear(privateKeyInfo);
        }
    }
}
