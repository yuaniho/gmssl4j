package org.yuaniho.crypto.cipher.block;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.cipher.stream.StreamCipher;

final class CfbBlockStreamCipher implements StreamCipher {
    private final BlockEngine engine;
    private final int blockSize;
    private final boolean forEncryption;
    private final byte[] initialIv;
    private final byte[] iv;
    private final byte[] keyStream;
    private final byte[] feedback;
    private int keyStreamOffset;

    CfbBlockStreamCipher(BlockEngine engine, int blockSize, byte[] iv, boolean forEncryption) {
        if (engine == null || blockSize <= 0 || iv == null || iv.length != blockSize) {
            throw new GmSSLException("Invalid CFB stream cipher");
        }

        this.engine = engine;
        this.blockSize = blockSize;
        this.forEncryption = forEncryption;
        this.initialIv = Bytes.copy(iv);
        this.iv = new byte[blockSize];
        this.keyStream = new byte[blockSize];
        this.feedback = new byte[blockSize];
        reset();
    }

    @Override
    public int update(byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset) {
        Bytes.checkRange(input, inputOffset, inputLength);
        Bytes.checkRange(output, outputOffset, inputLength);

        for (int i = 0; i < inputLength; i++) {
            if (keyStreamOffset == blockSize) {
                engine.cryptBlock(iv, 0, keyStream, 0);
                keyStreamOffset = 0;
            }

            int inByte = input[inputOffset + i] & 0xff;
            int outByte = inByte ^ (keyStream[keyStreamOffset] & 0xff);
            output[outputOffset + i] = (byte) outByte;
            feedback[keyStreamOffset] = (byte) (forEncryption ? outByte : inByte);

            keyStreamOffset++;
            if (keyStreamOffset == blockSize) {
                System.arraycopy(feedback, 0, iv, 0, blockSize);
                Bytes.clear(feedback);
            }
        }
        return inputLength;
    }

    @Override
    public void reset() {
        System.arraycopy(initialIv, 0, iv, 0, blockSize);
        Bytes.clear(keyStream);
        Bytes.clear(feedback);
        keyStreamOffset = blockSize;
    }

    @Override
    public void clear() {
        Bytes.clear(initialIv);
        Bytes.clear(iv);
        Bytes.clear(keyStream);
        Bytes.clear(feedback);
        keyStreamOffset = blockSize;
    }
}
