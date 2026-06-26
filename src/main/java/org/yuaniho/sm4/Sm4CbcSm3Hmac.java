package org.yuaniho.sm4;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.ConstantTime;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.cipher.block.BlockCiphers;
import org.yuaniho.sm3.Sm3Hmac;

import static org.yuaniho.tag.ModeTag.Block.CBC;
import static org.yuaniho.tag.ModeTag.Block.PKCS7_PADDING;

public final class Sm4CbcSm3Hmac {
    public static final int KEY_SIZE = Sm4Support.KEY_SIZE + Sm3Hmac.MAC_SIZE;
    public static final int TAG_SIZE = Sm3Hmac.MAC_SIZE;

    private Sm4CbcSm3Hmac() {
    }

    public static byte[] encrypt(byte[] key, byte[] iv, byte[] plaintext) {
        return encrypt(key, iv, null, plaintext);
    }

    public static byte[] encrypt(byte[] key, byte[] iv, byte[] aad, byte[] plaintext) {
        checkKey(key);
        checkIv(iv);
        if (plaintext == null) {
            throw new GmSSLException("Invalid SM4-CBC-SM3-HMAC plaintext");
        }

        byte[] cipherKey = null;
        byte[] macKey = null;
        byte[] ciphertext = null;
        byte[] tag = null;
        try {
            cipherKey = Bytes.copyOfRange(key, 0, Sm4Support.KEY_SIZE);
            macKey = Bytes.copyOfRange(key, Sm4Support.KEY_SIZE, TAG_SIZE);
            ciphertext = BlockCiphers.encrypt(Sm4BlockCipherMeta.SM4_META, CBC, PKCS7_PADDING,
                    cipherKey, iv, plaintext);
            tag = tag(macKey, aad, ciphertext);
            return Bytes.concat(ciphertext, tag);
        } finally {
            Bytes.clear(cipherKey);
            Bytes.clear(macKey);
            Bytes.clear(ciphertext);
            Bytes.clear(tag);
        }
    }

    public static byte[] decrypt(byte[] key, byte[] iv, byte[] input) {
        return decrypt(key, iv, null, input);
    }

    public static byte[] decrypt(byte[] key, byte[] iv, byte[] aad, byte[] input) {
        checkKey(key);
        checkIv(iv);
        if (input == null || input.length < TAG_SIZE) {
            throw new GmSSLException("Invalid SM4-CBC-SM3-HMAC input");
        }

        byte[] cipherKey = null;
        byte[] macKey = null;
        byte[] ciphertext = null;
        byte[] expectedTag = null;
        byte[] actualTag = null;
        try {
            int ciphertextLen = input.length - TAG_SIZE;
            cipherKey = Bytes.copyOfRange(key, 0, Sm4Support.KEY_SIZE);
            macKey = Bytes.copyOfRange(key, Sm4Support.KEY_SIZE, TAG_SIZE);
            ciphertext = Bytes.copyOfRange(input, 0, ciphertextLen);
            expectedTag = Bytes.copyOfRange(input, ciphertextLen, TAG_SIZE);
            actualTag = tag(macKey, aad, ciphertext);

            if (!ConstantTime.equals(actualTag, expectedTag)) {
                throw new GmSSLException("Invalid SM4-CBC-SM3-HMAC tag");
            }

            return BlockCiphers.decrypt(Sm4BlockCipherMeta.SM4_META, CBC, PKCS7_PADDING,
                    cipherKey, iv, ciphertext);
        } finally {
            Bytes.clear(cipherKey);
            Bytes.clear(macKey);
            Bytes.clear(ciphertext);
            Bytes.clear(expectedTag);
            Bytes.clear(actualTag);
        }
    }

    private static byte[] tag(byte[] macKey, byte[] aad, byte[] ciphertext) {
        Sm3Hmac hmac = new Sm3Hmac(macKey);
        if (aad != null && aad.length > 0) {
            hmac.update(aad);
        }
        hmac.update(ciphertext);
        return hmac.doFinal();
    }

    private static void checkKey(byte[] key) {
        if (key == null || key.length != KEY_SIZE) {
            throw new GmSSLException("Invalid SM4-CBC-SM3-HMAC key");
        }
    }

    private static void checkIv(byte[] iv) {
        if (iv == null || iv.length != Sm4Support.BLOCK_SIZE) {
            throw new GmSSLException("Invalid SM4-CBC-SM3-HMAC IV");
        }
    }
}
