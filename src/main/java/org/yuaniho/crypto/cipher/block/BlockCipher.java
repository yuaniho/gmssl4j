package org.yuaniho.crypto.cipher.block;

import org.yuaniho.core.GmSSLException;

/**
 * block cipher algorithm interface
 */
public interface BlockCipher {

    /**
     * get metadata of this block cipher algorithm
     *
     * @return a block cipher metadata object
     */
    BlockCipherMeta meta();

    /**
     * initialize this block cipher
     *
     * @param forEncryption true for encryption, false for decryption
     * @param mode the block cipher mode name
     * @param padding the block cipher padding name
     * @param key the block cipher key
     * @param iv the initialization vector
     */
    void init(boolean forEncryption, String mode, String padding, byte[] key, byte[] iv);

    /**
     * initialize this block cipher with AEAD parameters
     *
     * @param forEncryption true for encryption, false for decryption
     * @param mode the block cipher mode name
     * @param padding the block cipher padding name
     * @param key the block cipher key
     * @param iv the initialization vector
     * @param tagBits the authentication tag length in bits
     */
    default void init(boolean forEncryption, String mode, String padding,
                      byte[] key, byte[] iv, int tagBits) {
        throw new GmSSLException("Unsupported AEAD block cipher mode");
    }

    /**
     * update this block cipher with additional authenticated data
     *
     * @param input the additional authenticated data byte array
     * @param offset the start offset in the input byte array
     * @param length the number of bytes to update
     */
    default void updateAAD(byte[] input, int offset, int length) {
        throw new GmSSLException("Unsupported AEAD block cipher mode");
    }

    /**
     * update this block cipher with additional authenticated data
     *
     * @param input the additional authenticated data byte array
     */
    default void updateAAD(byte[] input) {
        updateAAD(input, 0, input.length);
    }

    /**
     * get maximum output size for the given input length
     *
     * @param inputLength the input length in bytes
     * @return the maximum output size in bytes
     */
    int outputSize(int inputLength);

    /**
     * update this block cipher with input byte array range
     *
     * @param input the input byte array
     * @param inputOffset the start offset in the input byte array
     * @param inputLength the number of bytes to update
     * @param output the output byte array
     * @param outputOffset the start offset in the output byte array
     * @return the number of bytes written
     */
    int update(byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset);

    /**
     * finish this block cipher and write the final output
     *
     * @param output the output byte array
     * @param outputOffset the start offset in the output byte array
     * @return the number of bytes written
     */
    int doFinal(byte[] output, int outputOffset);

    /**
     * reset this block cipher state
     */
    void reset();
}
