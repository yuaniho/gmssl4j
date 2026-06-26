package org.yuaniho.crypto.cipher;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;

import static org.yuaniho.core.Endian.getLongBE;
import static org.yuaniho.core.Endian.putLongBE;

public final class GHash {
    private static final int BLOCK_SIZE = Gf128.BLOCK_SIZE;

    private final Gf128Multiplier multiplier;
    private final byte[] buffer = new byte[BLOCK_SIZE];

    private long yHi;
    private long yLo;
    private long aadLength;
    private long dataLength;
    private int bufferLen;
    private boolean dataStarted;
    private boolean finished;

    public GHash(byte[] h) {
        checkHashSubkey(h);
        this.multiplier = Gf128.multiplier(h);
    }

    public static byte[] hash(byte[] h, byte[] aad, byte[] data) {
        GHash ghash = new GHash(h);
        byte[] output = new byte[BLOCK_SIZE];

        try {
            if (aad != null && aad.length > 0) {
                ghash.updateAAD(aad, 0, aad.length);
            }

            if (data != null && data.length > 0) {
                ghash.update(data, 0, data.length);
            }

            ghash.doFinal(output, 0);
            return output;
        } finally {
            ghash.clear();
        }
    }

    public void updateAAD(byte[] input, int offset, int length) {
        checkNotFinished();

        if (dataStarted) {
            throw new GmSSLException("GHASH AAD must be supplied before data");
        }

        Bytes.checkRange(input, offset, length);

        aadLength += length;
        update0(input, offset, length);
    }

    public void update(byte[] input, int offset, int length) {
        checkNotFinished();
        Bytes.checkRange(input, offset, length);

        if (!dataStarted) {
            finishPaddedBlock();
            dataStarted = true;
        }

        dataLength += length;
        update0(input, offset, length);
    }

    public void doFinal(byte[] output, int offset) {
        checkNotFinished();
        Bytes.checkRange(output, offset, BLOCK_SIZE);

        finishPaddedBlock();

        updateBlock(aadLength << 3, dataLength << 3);

        putLongBE(output, offset, yHi);
        putLongBE(output, offset + Long.BYTES, yLo);

        finished = true;
    }

    public void updateDataBlock(long blockHi, long blockLo) {
        checkNotFinished();

        if (!dataStarted) {
            finishPaddedBlock();
            dataStarted = true;
        }

        if (bufferLen != 0) {
            throw new GmSSLException("GHASH full-block update after partial data block");
        }

        dataLength += BLOCK_SIZE;
        updateBlock(blockHi, blockLo);
    }

    public void clear() {
        multiplier.clear();
        Bytes.clear(buffer);

        yHi = 0L;
        yLo = 0L;
        aadLength = 0L;
        dataLength = 0L;
        bufferLen = 0;
        dataStarted = false;
        finished = true;
    }

    private void update0(byte[] input, int offset, int length) {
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
                updateBlock(getLongBE(buffer, 0), getLongBE(buffer, Long.BYTES));
                Bytes.clear(buffer);
                bufferLen = 0;
            }
        }

        while (length >= BLOCK_SIZE) {
            updateBlock(getLongBE(input, offset), getLongBE(input, offset + Long.BYTES));

            offset += BLOCK_SIZE;
            length -= BLOCK_SIZE;
        }

        if (length > 0) {
            System.arraycopy(input, offset, buffer, 0, length);
            bufferLen = length;
        }
    }

    private void finishPaddedBlock() {
        if (bufferLen == 0) {
            return;
        }

        updateBlock(getLongBE(buffer, 0), getLongBE(buffer, Long.BYTES));
        Bytes.clear(buffer);
        bufferLen = 0;
    }

    private void updateBlock(byte[] block, int offset) {
        updateBlock(getLongBE(block, offset), getLongBE(block, offset + Long.BYTES));
    }

    private void updateBlock(long blockHi, long blockLo) {
        yHi ^= blockHi;
        yLo ^= blockLo;

        multiplier.multiplyInto(yHi, yLo);

        yHi = multiplier.resultHi();
        yLo = multiplier.resultLo();
    }

    private void checkNotFinished() {
        if (finished) {
            throw new GmSSLException("GHASH already finalized");
        }
    }

    private static void checkHashSubkey(byte[] h) {
        if (h == null || h.length != BLOCK_SIZE) {
            throw new GmSSLException("Invalid GHASH subkey");
        }
    }
}