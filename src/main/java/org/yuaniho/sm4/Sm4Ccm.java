package org.yuaniho.sm4;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.cipher.block.BlockCiphers;

import static org.yuaniho.tag.ModeTag.Block.CCM;
import static org.yuaniho.tag.ModeTag.Block.NO_PADDING;

public final class Sm4Ccm {
    public static final int KEY_SIZE = Sm4Support.KEY_SIZE;
    public static final int MIN_NONCE_SIZE = 7;
    public static final int MAX_NONCE_SIZE = 13;
    public static final int MIN_TAG_BITS = 32;
    public static final int MAX_TAG_BITS = 128;
    public static final int DEFAULT_TAG_BITS = 128;

    private Sm4Ccm() {
    }

    public static byte[] encrypt(byte[] key, byte[] nonce, byte[] plaintext) {
        return encrypt(key, nonce, null, plaintext);
    }

    public static byte[] encrypt(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext) {
        return encrypt(key, nonce, DEFAULT_TAG_BITS, aad, plaintext);
    }

    public static byte[] encrypt(byte[] key, byte[] nonce, int tagBits, byte[] aad, byte[] plaintext) {
        checkKey(key);
        checkNonce(nonce);
        checkTagBits(tagBits);
        if (plaintext == null) {
            throw new GmSSLException("Invalid SM4-CCM plaintext");
        }

        return BlockCiphers.encrypt(Sm4BlockCipherMeta.SM4_META, CCM, NO_PADDING,
                key, nonce, tagBits, aad, plaintext);
    }

    public static byte[] decrypt(byte[] key, byte[] nonce, byte[] input) {
        return decrypt(key, nonce, null, input);
    }

    public static byte[] decrypt(byte[] key, byte[] nonce, byte[] aad, byte[] input) {
        return decrypt(key, nonce, DEFAULT_TAG_BITS, aad, input);
    }

    public static byte[] decrypt(byte[] key, byte[] nonce, int tagBits, byte[] aad, byte[] input) {
        checkKey(key);
        checkNonce(nonce);
        checkTagBits(tagBits);
        int tagSize = tagBits / Byte.SIZE;
        if (input == null || input.length < tagSize) {
            throw new GmSSLException("Invalid SM4-CCM input");
        }

        return BlockCiphers.decrypt(Sm4BlockCipherMeta.SM4_META, CCM, NO_PADDING,
                key, nonce, tagBits, aad, input);
    }

    private static void checkKey(byte[] key) {
        if (key == null || key.length != KEY_SIZE) {
            throw new GmSSLException("Invalid SM4-CCM key");
        }
    }

    private static void checkNonce(byte[] nonce) {
        if (nonce == null || nonce.length < MIN_NONCE_SIZE || nonce.length > MAX_NONCE_SIZE) {
            throw new GmSSLException("Invalid SM4-CCM nonce");
        }
    }

    private static void checkTagBits(int tagBits) {
        if (tagBits < MIN_TAG_BITS || tagBits > MAX_TAG_BITS || tagBits % 16 != 0) {
            throw new GmSSLException("Invalid SM4-CCM tag length");
        }
    }
}
