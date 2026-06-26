package org.yuaniho.crypto.cipher.block;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;

/**
 * block cipher engine interface
 */
public interface BlockEngine {
    /**
     * initialize this block cipher engine
     *
     * @param forEncryption true for encryption, false for decryption
     * @param key the block cipher key
     */
    void init(boolean forEncryption, byte[] key);

    /**
     * encrypt or decrypt one block
     *
     * @param input the input byte array
     * @param inputOffset the start offset in the input byte array
     * @param output the output byte array
     * @param outputOffset the start offset in the output byte array
     */
    void cryptBlock(byte[] input, int inputOffset, byte[] output, int outputOffset);

    /**
     * encrypt or decrypt multiple continuous blocks.
     *
     * @param input the input byte array
     * @param inputOffset the start offset in the input byte array
     * @param output the output byte array
     * @param outputOffset the start offset in the output byte array
     * @param blockSize the block size in bytes
     * @param blocks the number of blocks to process
     */
    default void cryptBlocks(byte[] input, int inputOffset, byte[] output, int outputOffset,
                             int blockSize, int blocks) {
        int length = checkedLength(blockSize, blocks);
        Bytes.checkRange(input, inputOffset, length);
        Bytes.checkRange(output, outputOffset, length);

        for (int i = 0; i < blocks; i++) {
            cryptBlock(input, inputOffset, output, outputOffset);
            inputOffset += blockSize;
            outputOffset += blockSize;
        }
    }

    /**
     * reset this block cipher engine state
     */
    void reset();

    private static int checkedLength(int blockSize, int blocks) {
        if (blockSize <= 0) {
            throw new GmSSLException("Invalid block size");
        }
        if (blocks < 0) {
            throw new GmSSLException("Invalid block count");
        }

        long length = (long) blockSize * blocks;
        if (length > Integer.MAX_VALUE) {
            throw new GmSSLException("Block input too large");
        }
        return (int) length;
    }
}
