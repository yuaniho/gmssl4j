package org.yuaniho.sm4;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;

import static org.yuaniho.core.Endian.*;

public final class Sm4Xts {
    public static final int KEY_SIZE = Sm4Support.KEY_SIZE * 2;
    public static final int TWEAK_SIZE = Sm4Support.BLOCK_SIZE;
    public static final int MIN_INPUT_SIZE = Sm4Support.BLOCK_SIZE;

    private static final int BLOCK_SIZE = Sm4Support.BLOCK_SIZE;
    private static final int XTS_BATCH_BLOCKS = 512;
    private static final int XTS_BATCH_BYTES = XTS_BATCH_BLOCKS * BLOCK_SIZE;

    private Sm4Xts() {
    }

    public static byte[] encrypt(byte[] key, byte[] tweak, byte[] plaintext) {
        if (plaintext == null) {
            throw new GmSSLException("Invalid SM4-XTS plaintext");
        }
        return encrypt(key, tweak, plaintext, 0, plaintext.length);
    }

    public static byte[] encrypt(byte[] key, byte[] tweak, byte[] input, int offset, int length) {
        checkKey(key);
        checkTweak(tweak);
        checkInput(input, offset, length);

        Sm4Engine dataEngine = new Sm4Engine();
        Sm4Engine tweakEngine = new Sm4Engine();

        byte[] t = new byte[TWEAK_SIZE];
        byte[] output = new byte[length];
        byte[] block = new byte[BLOCK_SIZE];
        byte[] ctmp = new byte[BLOCK_SIZE];

        int tempBytes = tempBytesFor(length);
        byte[] work = new byte[tempBytes];
        byte[] encrypted = new byte[tempBytes];

        try {
            dataEngine.init(true, key, 0);
            tweakEngine.init(true, key, Sm4Support.KEY_SIZE);

            tweakEngine.cryptBlock(tweak, 0, t, 0);

            long tweakLo = getLongLE(t, 0);
            long tweakHi = getLongLE(t, 8);

            encryptDataUnit(
                    dataEngine,
                    tweakLo, tweakHi,
                    input, offset, length,
                    output, 0,
                    block, ctmp,
                    work, encrypted
            );

            return output;
        } finally {
            Bytes.clear(t);
            Bytes.clear(block);
            Bytes.clear(ctmp);
            Bytes.clear(work);
            Bytes.clear(encrypted);
        }
    }

    public static byte[] decrypt(byte[] key, byte[] tweak, byte[] ciphertext) {
        if (ciphertext == null) {
            throw new GmSSLException("Invalid SM4-XTS ciphertext");
        }
        return decrypt(key, tweak, ciphertext, 0, ciphertext.length);
    }

    public static byte[] decrypt(byte[] key, byte[] tweak, byte[] input, int offset, int length) {
        checkKey(key);
        checkTweak(tweak);
        checkInput(input, offset, length);

        Sm4Engine dataEngine = new Sm4Engine();
        Sm4Engine tweakEngine = new Sm4Engine();

        byte[] t = new byte[TWEAK_SIZE];
        byte[] output = new byte[length];
        byte[] block = new byte[BLOCK_SIZE];
        byte[] ctmp = new byte[BLOCK_SIZE];

        int tempBytes = tempBytesFor(length);
        byte[] work = new byte[tempBytes];
        byte[] encrypted = new byte[tempBytes];

        try {
            dataEngine.init(false, key, 0);
            tweakEngine.init(true, key, Sm4Support.KEY_SIZE);

            tweakEngine.cryptBlock(tweak, 0, t, 0);

            long tweakLo = getLongLE(t, 0);
            long tweakHi = getLongLE(t, 8);

            decryptDataUnit(
                    dataEngine,
                    tweakLo, tweakHi,
                    input, offset, length,
                    output, 0,
                    block, ctmp,
                    work, encrypted
            );

            return output;
        } finally {
            Bytes.clear(t);
            Bytes.clear(block);
            Bytes.clear(ctmp);
            Bytes.clear(work);
            Bytes.clear(encrypted);
        }
    }

    private static void encryptDataUnit(Sm4Engine engine,
                                        long tweakLo, long tweakHi,
                                        byte[] input, int inputOffset, int inputLength,
                                        byte[] output, int outputOffset,
                                        byte[] block, byte[] ctmp,
                                        byte[] work, byte[] encrypted) {
        int fullBlocks = inputLength / BLOCK_SIZE;
        int tailLength = inputLength % BLOCK_SIZE;

        int normalBlocks = tailLength == 0 ? fullBlocks : fullBlocks - 1;

        long[] tweakState = {tweakLo, tweakHi};

        cryptFullBlocksBatched(
                engine,
                input, inputOffset,
                output, outputOffset,
                normalBlocks,
                tweakState,
                work, encrypted
        );

        if (tailLength == 0) {
            return;
        }

        int inOff = inputOffset + normalBlocks * BLOCK_SIZE;
        int outOff = outputOffset + normalBlocks * BLOCK_SIZE;

        tweakLo = tweakState[0];
        tweakHi = tweakState[1];

        cryptBlock(engine, tweakLo, tweakHi, input, inOff, ctmp, 0, block);

        long nextLo = multiplyXLo(tweakLo, tweakHi);
        long nextHi = multiplyXHi(tweakLo, tweakHi);

        System.arraycopy(input, inOff + BLOCK_SIZE, block, 0, tailLength);
        System.arraycopy(ctmp, tailLength, block, tailLength, BLOCK_SIZE - tailLength);

        cryptBlock(engine, nextLo, nextHi, block, 0, output, outOff, block);

        System.arraycopy(ctmp, 0, output, outOff + BLOCK_SIZE, tailLength);
    }

    private static void decryptDataUnit(Sm4Engine engine,
                                        long tweakLo, long tweakHi,
                                        byte[] input, int inputOffset, int inputLength,
                                        byte[] output, int outputOffset,
                                        byte[] block, byte[] ctmp,
                                        byte[] work, byte[] encrypted) {
        int fullBlocks = inputLength / BLOCK_SIZE;
        int tailLength = inputLength % BLOCK_SIZE;

        int normalBlocks = tailLength == 0 ? fullBlocks : fullBlocks - 1;

        long[] tweakState = {tweakLo, tweakHi};

        cryptFullBlocksBatched(
                engine,
                input, inputOffset,
                output, outputOffset,
                normalBlocks,
                tweakState,
                work, encrypted
        );

        if (tailLength == 0) {
            return;
        }

        int inOff = inputOffset + normalBlocks * BLOCK_SIZE;
        int outOff = outputOffset + normalBlocks * BLOCK_SIZE;

        tweakLo = tweakState[0];
        tweakHi = tweakState[1];

        long nextLo = multiplyXLo(tweakLo, tweakHi);
        long nextHi = multiplyXHi(tweakLo, tweakHi);

        cryptBlock(engine, nextLo, nextHi, input, inOff, block, 0, ctmp);

        System.arraycopy(input, inOff + BLOCK_SIZE, ctmp, 0, tailLength);
        System.arraycopy(block, tailLength, ctmp, tailLength, BLOCK_SIZE - tailLength);

        cryptBlock(engine, tweakLo, tweakHi, ctmp, 0, output, outOff, ctmp);

        System.arraycopy(block, 0, output, outOff + BLOCK_SIZE, tailLength);
    }

    private static void cryptFullBlocksBatched(Sm4Engine engine,
                                               byte[] input, int inputOffset,
                                               byte[] output, int outputOffset,
                                               int blocks,
                                               long[] tweakState,
                                               byte[] work,
                                               byte[] encrypted) {
        if (blocks <= 0) {
            return;
        }

        int inOff = inputOffset;
        int outOff = outputOffset;
        int maxBatchBlocks = work.length / BLOCK_SIZE;

        long tweakLo = tweakState[0];
        long tweakHi = tweakState[1];

        while (blocks > 0) {
            int batchBlocks = Math.min(blocks, maxBatchBlocks);
            int batchBytes = batchBlocks * BLOCK_SIZE;

            long batchStartLo = tweakLo;
            long batchStartHi = tweakHi;

            for (int i = 0; i < batchBlocks; i++) {
                int p = i * BLOCK_SIZE;

                long x0 = getLongLE(input, inOff + p) ^ tweakLo;
                long x1 = getLongLE(input, inOff + p + 8) ^ tweakHi;

                putLongLE(work, p, x0);
                putLongLE(work, p + 8, x1);

                long nextLo = multiplyXLo(tweakLo, tweakHi);
                long nextHi = multiplyXHi(tweakLo, tweakHi);
                tweakLo = nextLo;
                tweakHi = nextHi;
            }

            engine.cryptBlocks(
                    work, 0,
                    encrypted, 0,
                    BLOCK_SIZE,
                    batchBlocks
            );

            long outTweakLo = batchStartLo;
            long outTweakHi = batchStartHi;

            for (int i = 0; i < batchBlocks; i++) {
                int p = i * BLOCK_SIZE;

                long y0 = getLongLE(encrypted, p) ^ outTweakLo;
                long y1 = getLongLE(encrypted, p + 8) ^ outTweakHi;

                putLongLE(output, outOff + p, y0);
                putLongLE(output, outOff + p + 8, y1);

                long nextLo = multiplyXLo(outTweakLo, outTweakHi);
                long nextHi = multiplyXHi(outTweakLo, outTweakHi);
                outTweakLo = nextLo;
                outTweakHi = nextHi;
            }

            inOff += batchBytes;
            outOff += batchBytes;
            blocks -= batchBlocks;
        }

        tweakState[0] = tweakLo;
        tweakState[1] = tweakHi;
    }

    private static void cryptBlock(Sm4Engine engine,
                                   long tweakLo, long tweakHi,
                                   byte[] input, int inputOffset,
                                   byte[] output, int outputOffset,
                                   byte[] block) {
        long x0 = getLongLE(input, inputOffset) ^ tweakLo;
        long x1 = getLongLE(input, inputOffset + 8) ^ tweakHi;

        putLongLE(block, 0, x0);
        putLongLE(block, 8, x1);

        engine.cryptBlock(block, 0, block, 0);

        long y0 = getLongLE(block, 0) ^ tweakLo;
        long y1 = getLongLE(block, 8) ^ tweakHi;

        putLongLE(output, outputOffset, y0);
        putLongLE(output, outputOffset + 8, y1);
    }

    private static int tempBytesFor(int inputLength) {
        int fullBlocks = inputLength / BLOCK_SIZE;
        int tailLength = inputLength % BLOCK_SIZE;
        int normalBlocks = tailLength == 0 ? fullBlocks : fullBlocks - 1;
        int batchBlocks = Math.min(XTS_BATCH_BLOCKS, Math.max(1, normalBlocks));
        return batchBlocks * BLOCK_SIZE;
    }

    private static long multiplyXLo(long lo, long hi) {
        long carry = hi >>> 63;
        return (lo << 1) ^ (carry * 0x87L);
    }

    private static long multiplyXHi(long lo, long hi) {
        return (hi << 1) | (lo >>> 63);
    }

    private static void checkKey(byte[] key) {
        if (key == null || key.length != KEY_SIZE) {
            throw new GmSSLException("Invalid SM4-XTS key");
        }
    }

    private static void checkTweak(byte[] tweak) {
        if (tweak == null || tweak.length != TWEAK_SIZE) {
            throw new GmSSLException("Invalid SM4-XTS tweak");
        }
    }

    private static void checkInput(byte[] input, int offset, int length) {
        Bytes.checkRange(input, offset, length);
        if (length < MIN_INPUT_SIZE) {
            throw new GmSSLException("Invalid SM4-XTS input length");
        }
    }
}