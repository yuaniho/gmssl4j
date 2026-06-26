package org.yuaniho.crypto.cipher.block;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;

import java.util.Arrays;
import java.util.function.Supplier;

/**
 * block cipher utility class
 */
public final class BlockCiphers {
    private static final BlockCipherRepository repo = new BlockCipherRepository();

    static {
        repo.register(BlockCipherMetas.AES_META, () -> new JdkBlockCipher(BlockCipherMetas.AES_META));
    }

    private BlockCiphers() {
    }

    public static void register(BlockCipherMeta meta, Supplier<BlockCipher> supplier) {
        repo.register(meta, supplier);
    }

    public static void registerEngine(BlockCipherMeta meta, Supplier<BlockEngine> supplier) {
        if (meta == null || supplier == null) {
            throw new GmSSLException("Cannot register block engine: metadata and supplier must both be non-null");
        }
        repo.register(meta, () -> new GenericBlockCipher(meta, supplier));
    }

    /**
     * get a new block cipher object by metadata
     *
     * @param meta the block cipher metadata
     * @return a new block cipher object
     */
    public static BlockCipher getCipher(BlockCipherMeta meta) {
        return repo.getCipher(meta);
    }

    /**
     * get a new block cipher object by algorithm name
     *
     * @param algorithm the block cipher algorithm name
     * @return a new block cipher object
     */
    public static BlockCipher getCipher(String algorithm) {
        return repo.getCipher(algorithm);
    }

    /**
     * get block cipher metadata by algorithm name
     *
     * @param algorithm the block cipher algorithm name
     * @return the block cipher metadata
     */
    public static BlockCipherMeta getMetaByAlgorithm(String algorithm) {
        return repo.getMetaByAlgorithm(algorithm);
    }

    /**
     * encrypt input data with specified block cipher metadata
     *
     * @param meta the block cipher metadata
     * @param mode the block cipher mode name
     * @param padding the block cipher padding name
     * @param key the block cipher key
     * @param iv the initialization vector
     * @param input the input data
     * @return the ciphertext
     */
    public static byte[] encrypt(BlockCipherMeta meta, String mode, String padding,
                                 byte[] key, byte[] iv, byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null block cipher input");
        }
        return encrypt(meta, mode, padding, key, iv, input, 0, input.length);
    }

    /**
     * encrypt input data range with specified block cipher metadata
     *
     * @param meta the block cipher metadata
     * @param mode the block cipher mode name
     * @param padding the block cipher padding name
     * @param key the block cipher key
     * @param iv the initialization vector
     * @param input the input data
     * @param offset the start offset
     * @param length the number of bytes to encrypt
     * @return the ciphertext
     */
    public static byte[] encrypt(BlockCipherMeta meta, String mode, String padding,
                                 byte[] key, byte[] iv, byte[] input, int offset, int length) {
        BlockCipher cipher = getCipher(meta);
        cipher.init(true, mode, padding, key, iv);
        return doCipher(cipher, input, offset, length);
    }

    /**
     * encrypt input data with specified block cipher algorithm, mode and padding
     *
     * @param algorithm the block cipher algorithm name
     * @param mode the block cipher mode name
     * @param padding the block cipher padding name
     * @param key the block cipher key
     * @param iv the initialization vector
     * @param input the input data
     * @return the ciphertext
     */
    public static byte[] encrypt(String algorithm, String mode, String padding,
                                 byte[] key, byte[] iv, byte[] input) {
        return encrypt(getMetaByAlgorithm(algorithm), mode, padding, key, iv, input);
    }

    /**
     * encrypt input data with specified AEAD block cipher metadata
     *
     * @param meta the block cipher metadata
     * @param mode the block cipher mode name
     * @param padding the block cipher padding name
     * @param key the block cipher key
     * @param iv the initialization vector
     * @param tagBits the authentication tag length in bits
     * @param aad the additional authenticated data byte array
     * @param input the input data
     * @return the ciphertext with authentication tag
     */
    public static byte[] encrypt(BlockCipherMeta meta, String mode, String padding,
                                 byte[] key, byte[] iv, int tagBits, byte[] aad, byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null block cipher input");
        }
        return encrypt(meta, mode, padding, key, iv, tagBits, aad, input, 0, input.length);
    }

    /**
     * encrypt input data range with specified AEAD block cipher metadata
     *
     * @param meta the block cipher metadata
     * @param mode the block cipher mode name
     * @param padding the block cipher padding name
     * @param key the block cipher key
     * @param iv the initialization vector
     * @param tagBits the authentication tag length in bits
     * @param aad the additional authenticated data byte array
     * @param input the input data
     * @param offset the start offset
     * @param length the number of bytes to encrypt
     * @return the ciphertext with authentication tag
     */
    public static byte[] encrypt(BlockCipherMeta meta, String mode, String padding,
                                 byte[] key, byte[] iv, int tagBits, byte[] aad,
                                 byte[] input, int offset, int length) {
        BlockCipher cipher = getCipher(meta);
        cipher.init(true, mode, padding, key, iv, tagBits);
        return doCipher(cipher, aad, input, offset, length);
    }

    /**
     * encrypt input data with specified AEAD block cipher algorithm
     *
     * @param algorithm the block cipher algorithm name
     * @param mode the block cipher mode name
     * @param padding the block cipher padding name
     * @param key the block cipher key
     * @param iv the initialization vector
     * @param tagBits the authentication tag length in bits
     * @param aad the additional authenticated data byte array
     * @param input the input data
     * @return the ciphertext with authentication tag
     */
    public static byte[] encrypt(String algorithm, String mode, String padding,
                                 byte[] key, byte[] iv, int tagBits, byte[] aad, byte[] input) {
        return encrypt(getMetaByAlgorithm(algorithm), mode, padding, key, iv, tagBits, aad, input);
    }

    /**
     * decrypt input data with specified block cipher metadata
     *
     * @param meta the block cipher metadata
     * @param mode the block cipher mode name
     * @param padding the block cipher padding name
     * @param key the block cipher key
     * @param iv the initialization vector
     * @param input the input data
     * @return the plaintext
     */
    public static byte[] decrypt(BlockCipherMeta meta, String mode, String padding,
                                 byte[] key, byte[] iv, byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null block cipher input");
        }
        return decrypt(meta, mode, padding, key, iv, input, 0, input.length);
    }

    /**
     * decrypt input data range with specified block cipher metadata
     *
     * @param meta the block cipher metadata
     * @param mode the block cipher mode name
     * @param padding the block cipher padding name
     * @param key the block cipher key
     * @param iv the initialization vector
     * @param input the input data
     * @param offset the start offset
     * @param length the number of bytes to decrypt
     * @return the plaintext
     */
    public static byte[] decrypt(BlockCipherMeta meta, String mode, String padding,
                                 byte[] key, byte[] iv, byte[] input, int offset, int length) {
        BlockCipher cipher = getCipher(meta);
        cipher.init(false, mode, padding, key, iv);
        return doCipher(cipher, input, offset, length);
    }

    /**
     * decrypt input data with specified block cipher algorithm, mode and padding
     *
     * @param algorithm the block cipher algorithm name
     * @param mode the block cipher mode name
     * @param padding the block cipher padding name
     * @param key the block cipher key
     * @param iv the initialization vector
     * @param input the input data
     * @return the plaintext
     */
    public static byte[] decrypt(String algorithm, String mode, String padding,
                                 byte[] key, byte[] iv, byte[] input) {
        return decrypt(getMetaByAlgorithm(algorithm), mode, padding, key, iv, input);
    }

    /**
     * decrypt input data with specified AEAD block cipher metadata
     *
     * @param meta the block cipher metadata
     * @param mode the block cipher mode name
     * @param padding the block cipher padding name
     * @param key the block cipher key
     * @param iv the initialization vector
     * @param tagBits the authentication tag length in bits
     * @param aad the additional authenticated data byte array
     * @param input the input data
     * @return the plaintext
     */
    public static byte[] decrypt(BlockCipherMeta meta, String mode, String padding,
                                 byte[] key, byte[] iv, int tagBits, byte[] aad, byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null block cipher input");
        }
        return decrypt(meta, mode, padding, key, iv, tagBits, aad, input, 0, input.length);
    }

    /**
     * decrypt input data range with specified AEAD block cipher metadata
     *
     * @param meta the block cipher metadata
     * @param mode the block cipher mode name
     * @param padding the block cipher padding name
     * @param key the block cipher key
     * @param iv the initialization vector
     * @param tagBits the authentication tag length in bits
     * @param aad the additional authenticated data byte array
     * @param input the input data
     * @param offset the start offset
     * @param length the number of bytes to decrypt
     * @return the plaintext
     */
    public static byte[] decrypt(BlockCipherMeta meta, String mode, String padding,
                                 byte[] key, byte[] iv, int tagBits, byte[] aad,
                                 byte[] input, int offset, int length) {
        BlockCipher cipher = getCipher(meta);
        cipher.init(false, mode, padding, key, iv, tagBits);
        return doCipher(cipher, aad, input, offset, length);
    }

    /**
     * decrypt input data with specified AEAD block cipher algorithm
     *
     * @param algorithm the block cipher algorithm name
     * @param mode the block cipher mode name
     * @param padding the block cipher padding name
     * @param key the block cipher key
     * @param iv the initialization vector
     * @param tagBits the authentication tag length in bits
     * @param aad the additional authenticated data byte array
     * @param input the input data
     * @return the plaintext
     */
    public static byte[] decrypt(String algorithm, String mode, String padding,
                                 byte[] key, byte[] iv, int tagBits, byte[] aad, byte[] input) {
        return decrypt(getMetaByAlgorithm(algorithm), mode, padding, key, iv, tagBits, aad, input);
    }

    private static byte[] doCipher(BlockCipher cipher, byte[] input, int offset, int length) {
        Bytes.checkRange(input, offset, length);

        byte[] output = new byte[cipher.outputSize(length)];
        int written = cipher.update(input, offset, length, output, 0);
        written += cipher.doFinal(output, written);

        if (written == output.length) {
            return output;
        }
        return Arrays.copyOf(output, written);
    }

    private static byte[] doCipher(BlockCipher cipher, byte[] aad, byte[] input, int offset, int length) {
        if (aad != null && aad.length > 0) {
            cipher.updateAAD(aad);
        }
        return doCipher(cipher, input, offset, length);
    }
}
