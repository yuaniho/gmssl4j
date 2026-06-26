package org.yuaniho.crypto.cipher.block;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.cipher.stream.StreamCipher;
import org.yuaniho.crypto.cipher.stream.StreamKeyGenerator;

final class OfbBlockStreamCipher implements StreamCipher, StreamKeyGenerator {
    private final BlockEngine engine;
    private final int blockSize;
    private final byte[] initialIv;
    private final byte[] iv;
    private final byte[] keyStream;
    private int keyStreamOffset;

    OfbBlockStreamCipher(BlockEngine engine, int blockSize, byte[] iv) {
        if (engine == null || blockSize <= 0 || iv == null || iv.length != blockSize) {
            throw new GmSSLException("Invalid OFB stream cipher");
        }

        this.engine = engine;
        this.blockSize = blockSize;
        this.initialIv = Bytes.copy(iv);
        this.iv = new byte[blockSize];
        this.keyStream = new byte[blockSize];
        reset();
    }

    @Override
    public int update(byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset) {
        Bytes.checkRange(input, inputOffset, inputLength);
        Bytes.checkRange(output, outputOffset, inputLength);

        for (int i = 0; i < inputLength; i++) {
            if (keyStreamOffset == blockSize) {
                nextKeyStream();
            }

            output[outputOffset + i] = (byte) (input[inputOffset + i] ^ keyStream[keyStreamOffset++]);
        }
        return inputLength;
    }

    @Override
    public void generateStreamKey(byte[] output, int offset, int length) {
        Bytes.checkRange(output, offset, length);

        for (int i = 0; i < length; i++) {
            if (keyStreamOffset == blockSize) {
                nextKeyStream();
            }

            output[offset + i] = keyStream[keyStreamOffset++];
        }
    }

    @Override
    public void reset() {
        System.arraycopy(initialIv, 0, iv, 0, blockSize);
        Bytes.clear(keyStream);
        keyStreamOffset = blockSize;
    }

    @Override
    public void clear() {
        Bytes.clear(initialIv);
        Bytes.clear(iv);
        Bytes.clear(keyStream);
        keyStreamOffset = blockSize;
    }

    private void nextKeyStream() {
        engine.cryptBlock(iv, 0, keyStream, 0);
        System.arraycopy(keyStream, 0, iv, 0, blockSize);
        keyStreamOffset = 0;
    }
}
