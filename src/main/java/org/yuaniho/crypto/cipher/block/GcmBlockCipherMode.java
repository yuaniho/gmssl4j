package org.yuaniho.crypto.cipher.block;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.ConstantTime;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.cipher.GHash;

import java.util.function.Supplier;

import static org.yuaniho.tag.ModeTag.Block.NO_PADDING;
import static org.yuaniho.core.Endian.*;

final class GcmBlockCipherMode implements BlockCipherMode {
    private static final int BLOCK_SIZE = 16;
    private static final int MIN_TAG_BYTES = 4;
    private static final int MAX_TAG_BYTES = 16;
    private static final int CTR_BATCH_BLOCKS = 1024;
    private static final int CTR_BATCH_BYTES = BLOCK_SIZE * CTR_BATCH_BLOCKS;

    private final BlockCipherMeta meta;
    private final Supplier<BlockEngine> engineSupplier;
    private final boolean forEncryption;
    private final byte[] key;
    private final byte[] iv;
    private final int tagBytes;

    private final BlockCipherBuffer input = new BlockCipherBuffer();

    private BlockEngine engine;
    private GHash ghash;
    private byte[] h;
    private byte[] j0;
    private byte[] counter;
    private byte[] counterBatch;
    private byte[] keyStreamBatch;
    private byte[] tagBlock;
    private byte[] encryptedJ0;
    private byte[] actualTag;

    private boolean dataStarted;
    private boolean finished;

    GcmBlockCipherMode(BlockCipherMeta meta, Supplier<BlockEngine> engineSupplier,
                       boolean forEncryption, String padding, byte[] key, byte[] iv, int tagBits) {
        if (meta == null || engineSupplier == null) {
            throw new GmSSLException("Invalid GCM block cipher metadata or engine supplier");
        }
        if (meta.blockSize() != BLOCK_SIZE) {
            throw new GmSSLException("GCM requires a 128-bit block cipher");
        }
        if (!NO_PADDING.equals(padding)) {
            throw new GmSSLException("Invalid GCM padding");
        }
        if (key == null || !meta.supportsKeySize(key.length)) {
            throw new GmSSLException("Invalid GCM key");
        }
        if (iv == null || iv.length == 0) {
            throw new GmSSLException("Invalid GCM IV");
        }

        this.meta = meta;
        this.engineSupplier = engineSupplier;
        this.forEncryption = forEncryption;
        this.key = Bytes.copy(key);
        this.iv = Bytes.copy(iv);
        this.tagBytes = tagBytes(tagBits);

        reset();
    }

    @Override
    public void updateAAD(byte[] input, int offset, int length) {
        checkNotFinished();
        if (dataStarted) {
            throw new GmSSLException("Additional authenticated data must be supplied before cipher data");
        }
        Bytes.checkRange(input, offset, length);

        if (length > 0) {
            ghash.updateAAD(input, offset, length);
        }
    }

    @Override
    public int outputSize(int inputLength) {
        if (inputLength < 0) {
            throw new GmSSLException("Invalid GCM input length");
        }

        if (forEncryption) {
            return checkedOutputSize(inputLength, tagBytes);
        }

        long total = (long) input.length() + inputLength;
        if (total > Integer.MAX_VALUE) {
            throw new GmSSLException("GCM input too large");
        }

        return Math.max(0, (int) total - tagBytes);
    }

    @Override
    public int update(byte[] input, int inputOffset, int inputLength,
                      byte[] output, int outputOffset) {
        checkNotFinished();
        Bytes.checkRange(input, inputOffset, inputLength);

        if (inputLength == 0) {
            Bytes.checkRange(output, outputOffset, 0);
            return 0;
        }

        dataStarted = true;

        if (forEncryption) {
            Bytes.checkRange(output, outputOffset, inputLength);

            ctrCryptAndHash(input, inputOffset, inputLength, output, outputOffset);
            return inputLength;
        }

        Bytes.checkRange(output, outputOffset, 0);
        this.input.append(input, inputOffset, inputLength);
        return 0;
    }

    @Override
    public int doFinal(byte[] output, int outputOffset) {
        checkNotFinished();

        int written;
        if (forEncryption) {
            Bytes.checkRange(output, outputOffset, tagBytes);
            writeTag(output, outputOffset);
            written = tagBytes;
        } else {
            written = doFinalDecryption(output, outputOffset);
        }

        finished = true;
        return written;
    }

    @Override
    public void reset() {
        clearState();

        engine = engineSupplier.get();
        if (engine == null) {
            throw new GmSSLException("Invalid GCM block cipher engine for " + meta.algorithm());
        }
        engine.init(true, key);

        h = new byte[BLOCK_SIZE];
        engine.cryptBlock(ZERO_BLOCK, 0, h, 0);

        j0 = initialCounterBlock(h, iv);

        counter = new byte[BLOCK_SIZE];
        System.arraycopy(j0, 0, counter, 0, BLOCK_SIZE);
        incrementCounter32(counter);

        ghash = new GHash(h);

        counterBatch = new byte[CTR_BATCH_BYTES];
        keyStreamBatch = new byte[CTR_BATCH_BYTES];
        tagBlock = new byte[BLOCK_SIZE];
        encryptedJ0 = new byte[BLOCK_SIZE];
        actualTag = new byte[tagBytes];

        input.clear();
        dataStarted = false;
        finished = false;
    }

    private int doFinalDecryption(byte[] output, int outputOffset) {
        int inputLength = input.length();
        if (inputLength < tagBytes) {
            throw new GmSSLException("Invalid GCM input");
        }

        int ciphertextLength = inputLength - tagBytes;
        byte[] inputData = input.getBuffer();

        Bytes.checkRange(output, outputOffset, ciphertextLength);

        if (ciphertextLength > 0) {
            ghash.update(inputData, 0, ciphertextLength);
        }

        writeTag(actualTag, 0);

        if (!ConstantTime.equals(actualTag, 0, inputData, ciphertextLength, tagBytes)) {
            throw new GmSSLException("Invalid GCM tag");
        }

        ctrCrypt(inputData, 0, ciphertextLength, output, outputOffset);
        return ciphertextLength;
    }

    private void writeTag(byte[] output, int outputOffset) {
        ghash.doFinal(tagBlock, 0);
        engine.cryptBlock(j0, 0, encryptedJ0, 0);

        for (int i = 0; i < tagBytes; i++) {
            output[outputOffset + i] = (byte) (encryptedJ0[i] ^ tagBlock[i]);
        }

        Bytes.clear(tagBlock);
        Bytes.clear(encryptedJ0);
    }

    private void ctrCrypt(byte[] input, int inputOffset, int inputLength,
                          byte[] output, int outputOffset) {
        int in = inputOffset;
        int out = outputOffset;
        int remaining = inputLength;

        while (remaining >= BLOCK_SIZE) {
            int blocks = Math.min(CTR_BATCH_BLOCKS, remaining >>> 4);

            fillCounterBatch32(counter, counterBatch, blocks);
            engine.cryptBlocks(counterBatch, 0, keyStreamBatch, 0, BLOCK_SIZE, blocks);

            int bytes = blocks << 4;
            xorRange(input, in, keyStreamBatch, 0, output, out, bytes);

            in += bytes;
            out += bytes;
            remaining -= bytes;
        }

        if (remaining > 0) {
            engine.cryptBlock(counter, 0, keyStreamBatch, 0);
            incrementCounter32(counter);
            xorRange(input, in, keyStreamBatch, 0, output, out, remaining);
        }
    }

    private static void fillCounterBatch32(byte[] counter, byte[] batch, int blocks) {
        long prefix = getLongBE(counter, 0);
        int high = getIntBE(counter, 8);
        int low = getIntBE(counter, 12);

        int offset = 0;
        for (int i = 0; i < blocks; i++) {
            putLongBE(batch, offset, prefix);
            putIntBE(batch, offset + 8, high);
            putIntBE(batch, offset + 12, low);

            low++;
            offset += BLOCK_SIZE;
        }

        putIntBE(counter, 12, low);
    }

    private static byte[] initialCounterBlock(byte[] h, byte[] iv) {
        if (iv.length == 12) {
            byte[] j0 = new byte[BLOCK_SIZE];
            System.arraycopy(iv, 0, j0, 0, iv.length);
            j0[15] = 1;
            return j0;
        }

        return GHash.hash(h, null, iv);
    }

    private static void incrementCounter32(byte[] counter) {
        if (++counter[15] != 0) {
            return;
        }
        if (++counter[14] != 0) {
            return;
        }
        if (++counter[13] != 0) {
            return;
        }
        ++counter[12];
    }

    private static void xorRange(byte[] input, int inputOffset,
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

    private static int checkedOutputSize(int inputLength, int tagBytes) {
        long outputSize = (long) inputLength + tagBytes;
        if (outputSize > Integer.MAX_VALUE) {
            throw new GmSSLException("GCM output too large");
        }
        return (int) outputSize;
    }

    private static int tagBytes(int tagBits) {
        if ((tagBits & 7) != 0) {
            throw new GmSSLException("Invalid GCM tag length");
        }

        int tagBytes = tagBits >>> 3;
        if (tagBytes < MIN_TAG_BYTES || tagBytes > MAX_TAG_BYTES) {
            throw new GmSSLException("Invalid GCM tag length");
        }
        return tagBytes;
    }

    private void clearState() {
        if (ghash != null) {
            ghash.clear();
            ghash = null;
        }

        Bytes.clear(h);
        Bytes.clear(j0);
        Bytes.clear(counter);
        Bytes.clear(counterBatch);
        Bytes.clear(keyStreamBatch);
        Bytes.clear(tagBlock);
        Bytes.clear(encryptedJ0);
        Bytes.clear(actualTag);
    }

    private void checkNotFinished() {
        if (finished) {
            throw new GmSSLException("GCM block cipher already finalized");
        }
    }

    private static int getIntBE(byte[] input, int offset) {
        return ((input[offset] & 0xff) << 24)
                | ((input[offset + 1] & 0xff) << 16)
                | ((input[offset + 2] & 0xff) << 8)
                | (input[offset + 3] & 0xff);
    }

    private static void putIntBE(byte[] output, int offset, int value) {
        output[offset] = (byte) (value >>> 24);
        output[offset + 1] = (byte) (value >>> 16);
        output[offset + 2] = (byte) (value >>> 8);
        output[offset + 3] = (byte) value;
    }
    private void ctrCryptAndHash(byte[] input, int inputOffset, int inputLength,
                                 byte[] output, int outputOffset) {
        int in = inputOffset;
        int out = outputOffset;
        int remaining = inputLength;

        while (remaining >= BLOCK_SIZE) {
            int blocks = Math.min(CTR_BATCH_BLOCKS, remaining >>> 4);

            fillCounterBatch32(counter, counterBatch, blocks);
            engine.cryptBlocks(counterBatch, 0, keyStreamBatch, 0, BLOCK_SIZE, blocks);

            int bytes = blocks << 4;

            int inputBlock = in;
            int streamBlock = 0;
            int outputBlock = out;

            for (int i = 0; i < blocks; i++) {
                long cHi = getLongBE(input, inputBlock)
                        ^ getLongBE(keyStreamBatch, streamBlock);
                long cLo = getLongBE(input, inputBlock + Long.BYTES)
                        ^ getLongBE(keyStreamBatch, streamBlock + Long.BYTES);

                putLongBE(output, outputBlock, cHi);
                putLongBE(output, outputBlock + Long.BYTES, cLo);

                ghash.updateDataBlock(cHi, cLo);

                inputBlock += BLOCK_SIZE;
                streamBlock += BLOCK_SIZE;
                outputBlock += BLOCK_SIZE;
            }

            in += bytes;
            out += bytes;
            remaining -= bytes;
        }

        if (remaining > 0) {
            engine.cryptBlock(counter, 0, keyStreamBatch, 0);
            incrementCounter32(counter);

            xorRange(input, in, keyStreamBatch, 0, output, out, remaining);

            ghash.update(output, out, remaining);
        }
    }

//    private static long getLongBE(byte[] input, int offset) {
//        return ((long) (input[offset] & 0xff) << 56)
//                | ((long) (input[offset + 1] & 0xff) << 48)
//                | ((long) (input[offset + 2] & 0xff) << 40)
//                | ((long) (input[offset + 3] & 0xff) << 32)
//                | ((long) (input[offset + 4] & 0xff) << 24)
//                | ((long) (input[offset + 5] & 0xff) << 16)
//                | ((long) (input[offset + 6] & 0xff) << 8)
//                | (input[offset + 7] & 0xffL);
//    }
//
//    private static void putLongBE(byte[] output, int offset, long value) {
//        output[offset] = (byte) (value >>> 56);
//        output[offset + 1] = (byte) (value >>> 48);
//        output[offset + 2] = (byte) (value >>> 40);
//        output[offset + 3] = (byte) (value >>> 32);
//        output[offset + 4] = (byte) (value >>> 24);
//        output[offset + 5] = (byte) (value >>> 16);
//        output[offset + 6] = (byte) (value >>> 8);
//        output[offset + 7] = (byte) value;
//    }

    private static final byte[] ZERO_BLOCK = new byte[BLOCK_SIZE];
}