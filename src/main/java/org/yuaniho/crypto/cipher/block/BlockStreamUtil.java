package org.yuaniho.crypto.cipher.block;

import static org.yuaniho.core.Endian.getLongBE;
import static org.yuaniho.core.Endian.putLongBE;

final class BlockStreamUtil {
    private BlockStreamUtil() {}

    static void xorRange(byte[] input, int inputOffset,
                         byte[] mask, int maskOffset,
                         byte[] output, int outputOffset,
                         int length) {
        int i = 0;

        while (i + Long.BYTES <= length) {
            putLongBE(output, outputOffset + i,
                    getLongBE(input, inputOffset + i) ^ getLongBE(mask, maskOffset + i));
            i += Long.BYTES;
        }

        while (i < length) {
            output[outputOffset + i] = (byte) (input[inputOffset + i] ^ mask[maskOffset + i]);
            i++;
        }
    }

    static void xorPartial(byte[] input, int inputOffset, byte[] mask, int maskOffset,
                           byte[] output, int outputOffset, int length) {
        for (int i = 0; i < length; i++) {
            output[outputOffset + i] = (byte) (input[inputOffset + i] ^ mask[maskOffset + i]);
        }
    }

    static void incrementCounter(byte[] counter) {
        for (int i = counter.length - 1; i >= 0; i--) {
            counter[i]++;
            if (counter[i] != 0) {
                return;
            }
        }
    }

    static void incrementCounter16(byte[] counter) {
        if (++counter[15] != 0) {
            return;
        }
        if (++counter[14] != 0) {
            return;
        }
        if (++counter[13] != 0) {
            return;
        }
        if (++counter[12] != 0) {
            return;
        }
        if (++counter[11] != 0) {
            return;
        }
        if (++counter[10] != 0) {
            return;
        }
        if (++counter[9] != 0) {
            return;
        }
        if (++counter[8] != 0) {
            return;
        }
        if (++counter[7] != 0) {
            return;
        }
        if (++counter[6] != 0) {
            return;
        }
        if (++counter[5] != 0) {
            return;
        }
        if (++counter[4] != 0) {
            return;
        }
        if (++counter[3] != 0) {
            return;
        }
        if (++counter[2] != 0) {
            return;
        }
        if (++counter[1] != 0) {
            return;
        }
        ++counter[0];
    }
}
