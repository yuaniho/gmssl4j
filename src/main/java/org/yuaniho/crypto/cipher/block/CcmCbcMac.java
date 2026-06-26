package org.yuaniho.crypto.cipher.block;

import org.yuaniho.core.Bytes;

final class CcmCbcMac {
    private static final int BLOCK_SIZE = 16;

    private final BlockEngine engine;
    private final byte[] chain = new byte[BLOCK_SIZE];
    private final byte[] buffer = new byte[BLOCK_SIZE];
    private final byte[] block = new byte[BLOCK_SIZE];
    private int bufferLen;

    CcmCbcMac(BlockEngine engine) {
        this.engine = engine;
    }

    void update(byte[] input, int offset, int length) {
        Bytes.checkRange(input, offset, length);

        if (length == 0) {
            return;
        }

        if (bufferLen > 0) {
            int fill = Math.min(BLOCK_SIZE - bufferLen, length);
            System.arraycopy(input, offset, buffer, bufferLen, fill);
            bufferLen += fill;
            offset += fill;
            length -= fill;

            if (bufferLen == BLOCK_SIZE) {
                processBlock(buffer, 0);
                Bytes.clear(buffer);
                bufferLen = 0;
            }
        }

        while (length >= BLOCK_SIZE) {
            processBlock(input, offset);
            offset += BLOCK_SIZE;
            length -= BLOCK_SIZE;
        }

        if (length > 0) {
            System.arraycopy(input, offset, buffer, 0, length);
            bufferLen = length;
        }
    }

    void padBlock() {
        if (bufferLen == 0) {
            return;
        }

        processBlock(buffer, 0);
        Bytes.clear(buffer);
        bufferLen = 0;
    }

    void doFinal(byte[] output, int offset) {
        Bytes.checkRange(output, offset, BLOCK_SIZE);
        padBlock();
        System.arraycopy(chain, 0, output, offset, BLOCK_SIZE);
    }

    void clear() {
        Bytes.clear(chain);
        Bytes.clear(buffer);
        Bytes.clear(block);
        bufferLen = 0;
    }

    private void processBlock(byte[] input, int offset) {
        putLongBE(block, 0, getLongBE(chain, 0) ^ getLongBE(input, offset));
        putLongBE(block, Long.BYTES, getLongBE(chain, Long.BYTES) ^ getLongBE(input, offset + Long.BYTES));
        engine.cryptBlock(block, 0, chain, 0);
    }

    private static long getLongBE(byte[] input, int offset) {
        return ((long) (input[offset] & 0xff) << 56)
                | ((long) (input[offset + 1] & 0xff) << 48)
                | ((long) (input[offset + 2] & 0xff) << 40)
                | ((long) (input[offset + 3] & 0xff) << 32)
                | ((long) (input[offset + 4] & 0xff) << 24)
                | ((long) (input[offset + 5] & 0xff) << 16)
                | ((long) (input[offset + 6] & 0xff) << 8)
                | (input[offset + 7] & 0xffL);
    }

    private static void putLongBE(byte[] output, int offset, long value) {
        output[offset] = (byte) (value >>> 56);
        output[offset + 1] = (byte) (value >>> 48);
        output[offset + 2] = (byte) (value >>> 40);
        output[offset + 3] = (byte) (value >>> 32);
        output[offset + 4] = (byte) (value >>> 24);
        output[offset + 5] = (byte) (value >>> 16);
        output[offset + 6] = (byte) (value >>> 8);
        output[offset + 7] = (byte) value;
    }
}
