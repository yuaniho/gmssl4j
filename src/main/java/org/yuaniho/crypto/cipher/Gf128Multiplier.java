package org.yuaniho.crypto.cipher;

import org.yuaniho.core.Bytes;

import static org.yuaniho.core.Endian.getLongBE;
import static org.yuaniho.core.Endian.putLongBE;

final class Gf128Multiplier {
    private static final int BLOCK_BYTES = 16;
    private static final int BYTE_VALUES = 256;
    private static final int NIBBLES = 16;
    private static final int NIBBLE_POSITIONS = 32;
    private static final long REDUCTION = 0xe100000000000000L;

    private final long[] table;

    private long resultHi;
    private long resultLo;

    Gf128Multiplier(byte[] multiplier, int offset) {
        table = new long[BLOCK_BYTES * BYTE_VALUES * 2];
        init(multiplier, offset);
    }

    void multiply(byte[] input, int inputOffset, byte[] output, int outputOffset) {
        multiplyInto(getLongBE(input, inputOffset), getLongBE(input, inputOffset + Long.BYTES));
        putLongBE(output, outputOffset, resultHi);
        putLongBE(output, outputOffset + Long.BYTES, resultLo);
    }

    void multiplyInto(long inputHi, long inputLo) {
        long hi = 0L;
        long lo = 0L;
        long[] t = table;
        int off;

        off = (((int) (inputHi >>> 56) & 0xff) << 1);
        hi ^= t[off];
        lo ^= t[off + 1];

        off = (1 << 9) | (((int) (inputHi >>> 48) & 0xff) << 1);
        hi ^= t[off];
        lo ^= t[off + 1];

        off = (2 << 9) | (((int) (inputHi >>> 40) & 0xff) << 1);
        hi ^= t[off];
        lo ^= t[off + 1];

        off = (3 << 9) | (((int) (inputHi >>> 32) & 0xff) << 1);
        hi ^= t[off];
        lo ^= t[off + 1];

        off = (4 << 9) | (((int) (inputHi >>> 24) & 0xff) << 1);
        hi ^= t[off];
        lo ^= t[off + 1];

        off = (5 << 9) | (((int) (inputHi >>> 16) & 0xff) << 1);
        hi ^= t[off];
        lo ^= t[off + 1];

        off = (6 << 9) | (((int) (inputHi >>> 8) & 0xff) << 1);
        hi ^= t[off];
        lo ^= t[off + 1];

        off = (7 << 9) | (((int) inputHi & 0xff) << 1);
        hi ^= t[off];
        lo ^= t[off + 1];

        off = (8 << 9) | (((int) (inputLo >>> 56) & 0xff) << 1);
        hi ^= t[off];
        lo ^= t[off + 1];

        off = (9 << 9) | (((int) (inputLo >>> 48) & 0xff) << 1);
        hi ^= t[off];
        lo ^= t[off + 1];

        off = (10 << 9) | (((int) (inputLo >>> 40) & 0xff) << 1);
        hi ^= t[off];
        lo ^= t[off + 1];

        off = (11 << 9) | (((int) (inputLo >>> 32) & 0xff) << 1);
        hi ^= t[off];
        lo ^= t[off + 1];

        off = (12 << 9) | (((int) (inputLo >>> 24) & 0xff) << 1);
        hi ^= t[off];
        lo ^= t[off + 1];

        off = (13 << 9) | (((int) (inputLo >>> 16) & 0xff) << 1);
        hi ^= t[off];
        lo ^= t[off + 1];

        off = (14 << 9) | (((int) (inputLo >>> 8) & 0xff) << 1);
        hi ^= t[off];
        lo ^= t[off + 1];

        off = (15 << 9) | (((int) inputLo & 0xff) << 1);
        hi ^= t[off];
        lo ^= t[off + 1];

        resultHi = hi;
        resultLo = lo;
    }

    long resultHi() {
        return resultHi;
    }

    long resultLo() {
        return resultLo;
    }

    void clear() {
        Bytes.clear(table);
        resultHi = 0L;
        resultLo = 0L;
    }

    private void init(byte[] multiplier, int offset) {
        long[] nibbleTable = new long[NIBBLE_POSITIONS * NIBBLES * 2];

        try {
            initNibbleTable(multiplier, offset, nibbleTable);
            initByteTable(nibbleTable);
        } finally {
            Bytes.clear(nibbleTable);
        }
    }

    private void initByteTable(long[] nibbleTable) {
        for (int bytePosition = 0; bytePosition < BLOCK_BYTES; bytePosition++) {
            int highNibblePosition = bytePosition << 1;
            int lowNibblePosition = highNibblePosition + 1;

            for (int value = 0; value < BYTE_VALUES; value++) {
                int highNibble = value >>> 4;
                int lowNibble = value & 0x0f;

                int highOffset = nibbleTableOffset(highNibblePosition, highNibble);
                int lowOffset = nibbleTableOffset(lowNibblePosition, lowNibble);
                int outOffset = byteTableOffset(bytePosition, value);

                table[outOffset] = nibbleTable[highOffset] ^ nibbleTable[lowOffset];
                table[outOffset + 1] = nibbleTable[highOffset + 1] ^ nibbleTable[lowOffset + 1];
            }
        }
    }

    private static void initNibbleTable(byte[] multiplier, int offset, long[] nibbleTable) {
        long x0Hi = getLongBE(multiplier, offset);
        long x0Lo = getLongBE(multiplier, offset + Long.BYTES);

        for (int position = 0; position < NIBBLE_POSITIONS; position++) {
            long x1Hi = multiplyByXHi(x0Hi, x0Lo);
            long x1Lo = multiplyByXLo(x0Hi, x0Lo);

            long x2Hi = multiplyByXHi(x1Hi, x1Lo);
            long x2Lo = multiplyByXLo(x1Hi, x1Lo);

            long x3Hi = multiplyByXHi(x2Hi, x2Lo);
            long x3Lo = multiplyByXLo(x2Hi, x2Lo);

            long x4Hi = multiplyByXHi(x3Hi, x3Lo);
            long x4Lo = multiplyByXLo(x3Hi, x3Lo);

            for (int nibble = 1; nibble < NIBBLES; nibble++) {
                long hi = 0L;
                long lo = 0L;

                if ((nibble & 0x8) != 0) {
                    hi ^= x0Hi;
                    lo ^= x0Lo;
                }
                if ((nibble & 0x4) != 0) {
                    hi ^= x1Hi;
                    lo ^= x1Lo;
                }
                if ((nibble & 0x2) != 0) {
                    hi ^= x2Hi;
                    lo ^= x2Lo;
                }
                if ((nibble & 0x1) != 0) {
                    hi ^= x3Hi;
                    lo ^= x3Lo;
                }

                int tableOffset = nibbleTableOffset(position, nibble);
                nibbleTable[tableOffset] = hi;
                nibbleTable[tableOffset + 1] = lo;
            }

            x0Hi = x4Hi;
            x0Lo = x4Lo;
        }
    }

    private static long multiplyByXHi(long hi, long lo) {
        long out = hi >>> 1;

        if ((lo & 1L) != 0) {
            out ^= REDUCTION;
        }

        return out;
    }

    private static long multiplyByXLo(long hi, long lo) {
        return (lo >>> 1) | (hi << 63);
    }

    private static int nibbleTableOffset(int position, int nibble) {
        return (position * NIBBLES + nibble) * 2;
    }

    private static int byteTableOffset(int position, int value) {
        return (position << 9) | (value << 1);
    }
}