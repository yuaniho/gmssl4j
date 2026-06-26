package org.yuaniho.sm4;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.ConstantTime;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.cipher.block.BlockCipher;
import org.yuaniho.crypto.cipher.block.BlockCiphers;
import org.yuaniho.sm3.Sm3Hmac;

import static org.yuaniho.tag.ModeTag.Block.CTR;
import static org.yuaniho.tag.ModeTag.Block.NO_PADDING;

public final class Sm4CtrSm3Hmac {
    public static final int KEY_SIZE = Sm4Support.KEY_SIZE + Sm3Hmac.MAC_SIZE;
    public static final int TAG_SIZE = Sm3Hmac.MAC_SIZE;

    private Sm4CtrSm3Hmac() {
    }

    public static byte[] encrypt(byte[] key, byte[] iv, byte[] plaintext) {
        return encrypt(key, iv, null, plaintext);
    }

    public static byte[] encrypt(byte[] key, byte[] iv, byte[] aad, byte[] plaintext) {
        checkKey(key);
        checkIv(iv);
        if (plaintext == null) {
            throw new GmSSLException("Invalid SM4-CTR-SM3-HMAC plaintext");
        }

        byte[] cipherKey = null;
        byte[] macKey = null;
        byte[] output = null;
        boolean success = false;
        try {
            cipherKey = Bytes.copyOfRange(key, 0, Sm4Support.KEY_SIZE);
            macKey = Bytes.copyOfRange(key, Sm4Support.KEY_SIZE, TAG_SIZE);

            output = new byte[checkedOutputLength(plaintext.length)];
            ctrCrypt(true, cipherKey, iv, plaintext, 0, plaintext.length, output, 0);
            tag(macKey, aad, output, 0, plaintext.length, output, plaintext.length);

            success = true;
            return output;
        } finally {
            Bytes.clear(cipherKey);
            Bytes.clear(macKey);
            if (!success) {
                Bytes.clear(output);
            }
        }
    }

    public static byte[] decrypt(byte[] key, byte[] iv, byte[] input) {
        return decrypt(key, iv, null, input);
    }

    public static byte[] decrypt(byte[] key, byte[] iv, byte[] aad, byte[] input) {
        checkKey(key);
        checkIv(iv);
        if (input == null || input.length < TAG_SIZE) {
            throw new GmSSLException("Invalid SM4-CTR-SM3-HMAC input");
        }

        byte[] cipherKey = null;
        byte[] macKey = null;
        byte[] actualTag = null;
        byte[] output = null;
        boolean success = false;
        try {
            int ciphertextLen = input.length - TAG_SIZE;
            cipherKey = Bytes.copyOfRange(key, 0, Sm4Support.KEY_SIZE);
            macKey = Bytes.copyOfRange(key, Sm4Support.KEY_SIZE, TAG_SIZE);
            actualTag = tag(macKey, aad, input, 0, ciphertextLen);

            if (!ConstantTime.equals(actualTag, 0, input, ciphertextLen, TAG_SIZE)) {
                throw new GmSSLException("Invalid SM4-CTR-SM3-HMAC tag");
            }

            output = new byte[ciphertextLen];
            ctrCrypt(false, cipherKey, iv, input, 0, ciphertextLen, output, 0);

            success = true;
            return output;
        } finally {
            Bytes.clear(cipherKey);
            Bytes.clear(macKey);
            Bytes.clear(actualTag);
            if (!success) {
                Bytes.clear(output);
            }
        }
    }

    private static byte[] tag(byte[] macKey, byte[] aad, byte[] input, int offset, int length) {
        byte[] output = new byte[TAG_SIZE];
        tag(macKey, aad, input, offset, length, output, 0);
        return output;
    }

    private static void tag(byte[] macKey, byte[] aad, byte[] input, int offset, int length,
                            byte[] output, int outputOffset) {
        Sm3Hmac hmac = new Sm3Hmac(macKey);
        if (aad != null && aad.length > 0) {
            hmac.update(aad);
        }
        hmac.update(input, offset, length);
        hmac.doFinal(output, outputOffset);
    }

    private static void ctrCrypt(boolean forEncryption, byte[] key, byte[] iv,
                                 byte[] input, int inputOffset, int inputLength,
                                 byte[] output, int outputOffset) {
        BlockCipher cipher = BlockCiphers.getCipher(Sm4BlockCipherMeta.SM4_META);
        cipher.init(forEncryption, CTR, NO_PADDING, key, iv);

        int written = cipher.update(input, inputOffset, inputLength, output, outputOffset);
        written += cipher.doFinal(output, outputOffset + written);
        if (written != inputLength) {
            throw new GmSSLException("Invalid SM4-CTR-SM3-HMAC output length");
        }
    }

    private static int checkedOutputLength(int plaintextLength) {
        if (plaintextLength > Integer.MAX_VALUE - TAG_SIZE) {
            throw new GmSSLException("SM4-CTR-SM3-HMAC input too large");
        }
        return plaintextLength + TAG_SIZE;
    }

    private static void checkKey(byte[] key) {
        if (key == null || key.length != KEY_SIZE) {
            throw new GmSSLException("Invalid SM4-CTR-SM3-HMAC key");
        }
    }

    private static void checkIv(byte[] iv) {
        if (iv == null || iv.length != Sm4Support.BLOCK_SIZE) {
            throw new GmSSLException("Invalid SM4-CTR-SM3-HMAC IV");
        }
    }
}
