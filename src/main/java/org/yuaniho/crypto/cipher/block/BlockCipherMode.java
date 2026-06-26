package org.yuaniho.crypto.cipher.block;

import org.yuaniho.core.GmSSLException;

interface BlockCipherMode {
    default void updateAAD(byte[] input, int offset, int length) {
        throw new GmSSLException("Unsupported additional authenticated data");
    }

    int outputSize(int inputLength);

    int update(byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset);

    int doFinal(byte[] output, int outputOffset);

    void reset();
}
