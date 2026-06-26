package org.yuaniho.crypto.cipher.block;

import org.yuaniho.core.GmSSLException;

import java.util.Arrays;

/**
 * block cipher metadata class
 *
 * @param algorithm the block cipher algorithm name
 * @param blockSize the block size in bytes
 * @param keySizes the supported key sizes in bytes
 */
public record BlockCipherMeta(
        String algorithm,
        int blockSize,
        int[] keySizes
) {
    public BlockCipherMeta {
        if (algorithm == null || algorithm.isEmpty() || blockSize <= 0
                || keySizes == null || keySizes.length == 0) {
            throw new GmSSLException("Invalid block cipher metadata");
        }

        keySizes = keySizes.clone();
        for (int keySize : keySizes) {
            if (keySize <= 0) {
                throw new GmSSLException("Invalid block cipher key size");
            }
        }
    }

    /**
     * create a block cipher metadata object
     *
     * @param algorithm the block cipher algorithm name
     * @param blockSize the block size in bytes
     * @param keySizes the supported key sizes in bytes
     * @return a block cipher metadata object
     */
    public static BlockCipherMeta of(String algorithm, int blockSize, int... keySizes) {
        return new BlockCipherMeta(algorithm, blockSize, keySizes);
    }

    /**
     * get supported key sizes
     *
     * @return supported key sizes in bytes
     */
    @Override
    public int[] keySizes() {
        return keySizes.clone();
    }

    /**
     * check whether the key size is supported
     *
     * @param keySize the key size in bytes
     * @return true if the key size is supported
     */
    public boolean supportsKeySize(int keySize) {
        for (int supported : keySizes) {
            if (supported == keySize) {
                return true;
            }
        }
        return false;
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }
        if (!(obj instanceof BlockCipherMeta other)) {
            return false;
        }
        return blockSize == other.blockSize
                && algorithm.equals(other.algorithm)
                && Arrays.equals(keySizes, other.keySizes);
    }

    @Override
    public int hashCode() {
        int result = algorithm.hashCode();
        result = 31 * result + blockSize;
        result = 31 * result + Arrays.hashCode(keySizes);
        return result;
    }
}
