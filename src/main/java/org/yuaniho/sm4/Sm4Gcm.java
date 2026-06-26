package org.yuaniho.sm4;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.cipher.block.BlockCiphers;

import static org.yuaniho.tag.ModeTag.Block.GCM;
import static org.yuaniho.tag.ModeTag.Block.NO_PADDING;

public final class Sm4Gcm {
    public static final int KEY_SIZE = Sm4Support.KEY_SIZE;
    public static final int RECOMMENDED_IV_SIZE = 12;
    public static final int MIN_TAG_BITS = 32;
    public static final int MAX_TAG_BITS = 128;
    public static final int DEFAULT_TAG_BITS = 128;

    private Sm4Gcm() {
    }

    public static byte[] encrypt(byte[] key, byte[] iv, byte[] plaintext) {
        return encrypt(key, iv, null, plaintext);
    }

    public static byte[] encrypt(byte[] key, byte[] iv, byte[] aad, byte[] plaintext) {
        return encrypt(key, iv, DEFAULT_TAG_BITS, aad, plaintext);
    }

    public static byte[] encrypt(byte[] key, byte[] iv, int tagBits, byte[] aad, byte[] plaintext) {
        checkKey(key);
        checkIv(iv);
        checkTagBits(tagBits);
        if (plaintext == null) {
            throw new GmSSLException("Invalid SM4-GCM plaintext");
        }

        return BlockCiphers.encrypt(Sm4BlockCipherMeta.SM4_META, GCM, NO_PADDING,
                key, iv, tagBits, aad, plaintext);
    }

    public static byte[] decrypt(byte[] key, byte[] iv, byte[] input) {
        return decrypt(key, iv, null, input);
    }

    public static byte[] decrypt(byte[] key, byte[] iv, byte[] aad, byte[] input) {
        return decrypt(key, iv, DEFAULT_TAG_BITS, aad, input);
    }

    public static byte[] decrypt(byte[] key, byte[] iv, int tagBits, byte[] aad, byte[] input) {
        checkKey(key);
        checkIv(iv);
        checkTagBits(tagBits);
        int tagSize = tagBits / Byte.SIZE;
        if (input == null || input.length < tagSize) {
            throw new GmSSLException("Invalid SM4-GCM input");
        }

        return BlockCiphers.decrypt(Sm4BlockCipherMeta.SM4_META, GCM, NO_PADDING,
                key, iv, tagBits, aad, input);
    }

    private static void checkKey(byte[] key) {
        if (key == null || key.length != KEY_SIZE) {
            throw new GmSSLException("Invalid SM4-GCM key");
        }
    }

    private static void checkIv(byte[] iv) {
        if (iv == null || iv.length == 0) {
            throw new GmSSLException("Invalid SM4-GCM IV");
        }
    }

    private static void checkTagBits(int tagBits) {
        if (tagBits < MIN_TAG_BITS || tagBits > MAX_TAG_BITS || tagBits % Byte.SIZE != 0) {
            throw new GmSSLException("Invalid SM4-GCM tag length");
        }
    }
}
