package org.yuaniho.crypto.cipher.block;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.cipher.stream.StreamCipher;
import org.yuaniho.crypto.cipher.stream.StreamKeyGenerator;

import static org.yuaniho.core.Endian.getLongBE;
import static org.yuaniho.core.Endian.putLongBE;

final class CtrBlockStreamCipher implements StreamCipher, StreamKeyGenerator {
    private static final int CTR_BATCH_BLOCKS = 1024;
    private static final int CTR_BATCH_BYTES = 16 * CTR_BATCH_BLOCKS;

    private final BlockEngine engine;
    private final int blockSize;
    private final byte[] initialCounter;
    private final byte[] counter;
    private final byte[] keyStream;
    private final byte[] counterBatch;
    private final byte[] keyStreamBatch;
    private int keyStreamOffset;

    CtrBlockStreamCipher(BlockEngine engine, int blockSize, byte[] counter) {
        if (engine == null || blockSize <= 0 || counter == null || counter.length != blockSize) {
            throw new GmSSLException("Invalid CTR stream cipher");
        }

        this.engine = engine;
        this.blockSize = blockSize;
        this.initialCounter = Bytes.copy(counter);
        this.counter = new byte[blockSize];
        this.keyStream = new byte[blockSize];
        this.counterBatch = blockSize == 16 ? new byte[CTR_BATCH_BYTES] : null;
        this.keyStreamBatch = blockSize == 16 ? new byte[CTR_BATCH_BYTES] : null;
        reset();
    }

    @Override
    public int update(byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset) {
        Bytes.checkRange(input, inputOffset, inputLength);
        Bytes.checkRange(output, outputOffset, inputLength);

        if (inputLength == 0) {
            return 0;
        }

        if (blockSize == 16) {
            update16(input, inputOffset, inputLength, output, outputOffset);
        } else {
            updateGeneric(input, inputOffset, inputLength, output, outputOffset);
        }
        return inputLength;
    }

    @Override
    public void generateStreamKey(byte[] output, int offset, int length) {
        Bytes.checkRange(output, offset, length);

        if (length == 0) {
            return;
        }

        if (blockSize == 16) {
            generateStreamKey16(output, offset, length);
        } else {
            generateStreamKeyGeneric(output, offset, length);
        }
    }

    @Override
    public void reset() {
        System.arraycopy(initialCounter, 0, counter, 0, blockSize);
        Bytes.clear(keyStream);
        keyStreamOffset = blockSize;
    }

    @Override
    public void clear() {
        Bytes.clear(initialCounter);
        Bytes.clear(counter);
        Bytes.clear(keyStream);
        Bytes.clear(counterBatch);
        Bytes.clear(keyStreamBatch);
        keyStreamOffset = blockSize;
    }

    private void updateGeneric(byte[] input, int inputOffset, int inputLength,
                               byte[] output, int outputOffset) {
        for (int i = 0; i < inputLength; i++) {
            if (keyStreamOffset == blockSize) {
                engine.cryptBlock(counter, 0, keyStream, 0);
                BlockStreamUtil.incrementCounter(counter);
                keyStreamOffset = 0;
            }

            output[outputOffset + i] = (byte) (input[inputOffset + i] ^ keyStream[keyStreamOffset++]);
        }
    }

    private void update16(byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset) {
        int in = inputOffset;
        int out = outputOffset;
        int remaining = inputLength;

        if (keyStreamOffset < 16) {
            int len = Math.min(16 - keyStreamOffset, remaining);
            BlockStreamUtil.xorPartial(input, in, keyStream, keyStreamOffset, output, out, len);

            keyStreamOffset += len;
            in += len;
            out += len;
            remaining -= len;
        }

        while (remaining >= 16) {
            int blocks = Math.min(CTR_BATCH_BLOCKS, remaining >>> 4);
            int bytes = blocks << 4;

            fillCounterBatch(counterBatch, blocks);
            engine.cryptBlocks(counterBatch, 0, keyStreamBatch, 0, 16, blocks);
            BlockStreamUtil.xorRange(input, in, keyStreamBatch, 0, output, out, bytes);

            in += bytes;
            out += bytes;
            remaining -= bytes;
            keyStreamOffset = 16;
        }

        if (remaining > 0) {
            engine.cryptBlock(counter, 0, keyStream, 0);
            BlockStreamUtil.incrementCounter16(counter);
            BlockStreamUtil.xorPartial(input, in, keyStream, 0, output, out, remaining);
            keyStreamOffset = remaining;
        }
    }

    private void generateStreamKeyGeneric(byte[] output, int offset, int length) {
        for (int i = 0; i < length; i++) {
            if (keyStreamOffset == blockSize) {
                engine.cryptBlock(counter, 0, keyStream, 0);
                BlockStreamUtil.incrementCounter(counter);
                keyStreamOffset = 0;
            }

            output[offset + i] = keyStream[keyStreamOffset++];
        }
    }

    private void generateStreamKey16(byte[] output, int offset, int length) {
        int out = offset;
        int remaining = length;

        if (keyStreamOffset < 16) {
            int len = Math.min(16 - keyStreamOffset, remaining);
            System.arraycopy(keyStream, keyStreamOffset, output, out, len);
            keyStreamOffset += len;
            out += len;
            remaining -= len;
        }

        while (remaining >= 16) {
            int blocks = Math.min(CTR_BATCH_BLOCKS, remaining >>> 4);
            int bytes = blocks << 4;

            fillCounterBatch(counterBatch, blocks);
            engine.cryptBlocks(counterBatch, 0, output, out, 16, blocks);

            out += bytes;
            remaining -= bytes;
            keyStreamOffset = 16;
        }

        if (remaining > 0) {
            engine.cryptBlock(counter, 0, keyStream, 0);
            BlockStreamUtil.incrementCounter16(counter);
            System.arraycopy(keyStream, 0, output, out, remaining);
            keyStreamOffset = remaining;
        }
    }

    private void fillCounterBatch(byte[] batch, int blocks) {
        long hi = getLongBE(counter, 0);
        long lo = getLongBE(counter, 8);

        int offset = 0;
        for (int i = 0; i < blocks; i++) {
            putLongBE(batch, offset, hi);
            putLongBE(batch, offset + 8, lo);

            lo++;
            if (lo == 0) {
                hi++;
            }

            offset += 16;
        }

        putLongBE(counter, 0, hi);
        putLongBE(counter, 8, lo);
    }
}
