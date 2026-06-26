package org.yuaniho.crypto.cipher.block;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.cipher.stream.StreamCipher;

import java.util.function.Supplier;

import static org.yuaniho.tag.ModeTag.Block.CBC;
import static org.yuaniho.tag.ModeTag.Block.CFB;
import static org.yuaniho.tag.ModeTag.Block.CTR;
import static org.yuaniho.tag.ModeTag.Block.ECB;
import static org.yuaniho.tag.ModeTag.Block.NO_PADDING;
import static org.yuaniho.tag.ModeTag.Block.OFB;
import static org.yuaniho.tag.ModeTag.Block.PKCS7_PADDING;

import static org.yuaniho.core.Endian.*;

final class StandardBlockCipherMode implements BlockCipherMode {
    private final BlockCipherMeta meta;
    private final Supplier<BlockEngine> engineSupplier;
    private BlockEngine engine;
    private boolean forEncryption;
    private String mode;
    private String padding;
    private byte[] key;
    private byte[] iv;
    private byte[] buffer;
    private byte[] chain;
    private byte[] tmpBlock;
    private byte[] tmpBlock2;
    private StreamCipher streamCipher;
    private int bufferLen;
    private boolean initialized;
    private boolean finished;
    private static final int CBC_BATCH_BLOCKS = 1024;

    private byte[] cbcBatch;

    StandardBlockCipherMode(BlockCipherMeta meta, Supplier<BlockEngine> engineSupplier,
                            boolean forEncryption, String mode, String padding, byte[] key, byte[] iv) {
        if (meta == null || engineSupplier == null) {
            throw new GmSSLException("Invalid block cipher metadata or engine supplier");
        }
        this.meta = meta;
        this.engineSupplier = engineSupplier;
        init(forEncryption, mode, padding, key, iv);
    }

    private void init(boolean forEncryption, String mode, String padding, byte[] key, byte[] iv) {
        checkMode(mode);
        checkPadding(mode, padding);
        checkKey(key);
        checkIv(mode, iv);

        BlockEngine engine = engineSupplier.get();
        if (engine == null) {
            throw new GmSSLException("Invalid block cipher engine");
        }

        Bytes.clear(this.key);
        Bytes.clear(this.iv);

        int blockSize = meta.blockSize();
        this.engine = engine;
        this.forEncryption = forEncryption;
        this.mode = mode;
        this.padding = padding;
        this.key = Bytes.copy(key);
        this.iv = Bytes.copy(iv);
        this.buffer = new byte[blockSize];
        this.chain = new byte[blockSize];
        this.tmpBlock = new byte[blockSize];
        this.tmpBlock2 = new byte[blockSize];
        this.streamCipher = isStreamMode() ? createStreamCipher(mode, engine, blockSize, this.iv) : null;
        this.initialized = true;
        this.cbcBatch = new byte[blockSize * CBC_BATCH_BLOCKS];

        reset();
    }

    @Override
    public int outputSize(int inputLength) {
        checkInitialized();
        if (inputLength < 0) {
            throw new GmSSLException("Invalid block cipher input length");
        }
        if (isStreamMode()) {
            return inputLength;
        }

        int blockSize = blockSize();
        int total = bufferLen + inputLength;

        if (forEncryption && isPkcs7Padding()) {
            return total + blockSize - total % blockSize;
        }

        return total;
    }

    @Override
    public int update(byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset) {
        checkInitialized();
        checkNotFinished();
        Bytes.checkRange(input, inputOffset, inputLength);

        int outputSize = updateOutputSize(inputLength);
        Bytes.checkRange(output, outputOffset, outputSize);

        if (isStreamMode()) {
            updateStream(input, inputOffset, inputLength, output, outputOffset);
            return inputLength;
        }

        if (inputLength == 0) {
            return 0;
        }

        return updateBlock(input, inputOffset, inputLength, output, outputOffset);
    }

    private int updateBlock(byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset) {
        int blockSize = blockSize();
        int total = bufferLen + inputLength;
        int processLen = total / blockSize * blockSize;
        int written = 0;

        if (!forEncryption && isPkcs7Padding()
                && processLen > 0 && total % blockSize == 0) {
            processLen -= blockSize;
        }

        if (processLen == 0) {
            System.arraycopy(input, inputOffset, buffer, bufferLen, inputLength);
            bufferLen += inputLength;
            return 0;
        }

        int inOff = inputOffset;
        int remainingInput = inputLength;
        int remainingProcess = processLen;

        if (bufferLen > 0) {
            int fill = blockSize - bufferLen;
            if (fill > 0) {
                System.arraycopy(input, inOff, buffer, bufferLen, fill);
                inOff += fill;
                remainingInput -= fill;
                bufferLen += fill;
            }

            processBlock(buffer, 0, output, outputOffset);
            written = blockSize;
            remainingProcess -= blockSize;
            bufferLen = 0;
        }

        if (remainingProcess > 0) {
            int blocks = remainingProcess / blockSize;

            if (ECB.equals(mode)) {
                engine.cryptBlocks(input, inOff, output, outputOffset + written, blockSize, blocks);
                written += remainingProcess;
            } else if (CBC.equals(mode) && !forEncryption) {
                processCbcDecryptBlocks(input, inOff, blocks, output, outputOffset + written);
                written += remainingProcess;
            } else {
                for (int offset = 0; offset < remainingProcess; offset += blockSize) {
                    processBlock(input, inOff + offset, output, outputOffset + written);
                    written += blockSize;
                }
            }

            inOff += remainingProcess;
            remainingInput -= remainingProcess;
        }

        if (remainingInput > 0) {
            System.arraycopy(input, inOff, buffer, 0, remainingInput);
        }
        bufferLen = remainingInput;
        return written;
    }

    @Override
    public int doFinal(byte[] output, int outputOffset) {
        checkInitialized();
        checkNotFinished();

        int written;
        if (isStreamMode()) {
            Bytes.checkRange(output, outputOffset, 0);
            written = 0;
        } else if (forEncryption) {
            written = doFinalEncryption(output, outputOffset);
        } else {
            written = doFinalDecryption(output, outputOffset);
        }

        finished = true;
        return written;
    }

    @Override
    public void reset() {
        checkInitialized();
        engine.init(isStreamMode() || forEncryption, key);
        Bytes.clear(buffer);
        Bytes.clear(chain);
        Bytes.clear(tmpBlock);
        Bytes.clear(tmpBlock2);
        Bytes.clear(cbcBatch);
        bufferLen = 0;
        finished = false;

        if (iv != null && iv.length > 0) {
            System.arraycopy(iv, 0, chain, 0, iv.length);
        }

        if (streamCipher != null) {
            streamCipher.reset();
        }
    }

    private int doFinalEncryption(byte[] output, int outputOffset) {
        int blockSize = blockSize();

        if (isNoPadding()) {
            if (bufferLen != 0) {
                throw new GmSSLException("Invalid block cipher input length");
            }
            Bytes.checkRange(output, outputOffset, 0);
            return 0;
        }

        int paddingLen = blockSize - bufferLen;
        System.arraycopy(buffer, 0, tmpBlock, 0, bufferLen);
        for (int i = bufferLen; i < blockSize; i++) {
            tmpBlock[i] = (byte) paddingLen;
        }

        Bytes.checkRange(output, outputOffset, blockSize);
        processBlock(tmpBlock, 0, output, outputOffset);
        Bytes.clear(tmpBlock);
        bufferLen = 0;
        return blockSize;
    }

    private int doFinalDecryption(byte[] output, int outputOffset) {
        if (isNoPadding()) {
            if (bufferLen != 0) {
                throw new GmSSLException("Invalid block cipher input length");
            }
            Bytes.checkRange(output, outputOffset, 0);
            return 0;
        }

        int blockSize = blockSize();
        if (bufferLen != blockSize) {
            throw new GmSSLException("Invalid block cipher input length");
        }

        processBlock(buffer, 0, tmpBlock, 0);
        int paddingLen = tmpBlock[blockSize - 1] & 0xff;
        if (paddingLen <= 0 || paddingLen > blockSize) {
            throw new GmSSLException("Invalid block cipher padding");
        }

        for (int i = blockSize - paddingLen; i < blockSize; i++) {
            if ((tmpBlock[i] & 0xff) != paddingLen) {
                throw new GmSSLException("Invalid block cipher padding");
            }
        }

        int plainLen = blockSize - paddingLen;
        Bytes.checkRange(output, outputOffset, plainLen);
        System.arraycopy(tmpBlock, 0, output, outputOffset, plainLen);
        Bytes.clear(tmpBlock);
        bufferLen = 0;
        return plainLen;
    }

    private void processBlock(byte[] input, int inputOffset, byte[] output, int outputOffset) {
        int blockSize = blockSize();

        if (ECB.equals(mode)) {
            engine.cryptBlock(input, inputOffset, output, outputOffset);
            return;
        }

        if (CBC.equals(mode)) {
            if (forEncryption) {
                if (blockSize == 16) {
                    xor16(input, inputOffset, chain, tmpBlock, 0);
                } else {
                    for (int i = 0; i < blockSize; i++) {
                        tmpBlock[i] = (byte) (input[inputOffset + i] ^ chain[i]);
                    }
                }

                engine.cryptBlock(tmpBlock, 0, output, outputOffset);
                System.arraycopy(output, outputOffset, chain, 0, blockSize);
            } else {
                System.arraycopy(input, inputOffset, tmpBlock2, 0, blockSize);
                engine.cryptBlock(input, inputOffset, tmpBlock, 0);

                if (blockSize == 16) {
                    xor16(tmpBlock, 0, chain, output, outputOffset);
                } else {
                    for (int i = 0; i < blockSize; i++) {
                        output[outputOffset + i] = (byte) (tmpBlock[i] ^ chain[i]);
                    }
                }

                System.arraycopy(tmpBlock2, 0, chain, 0, blockSize);
            }
            return;
        }

        throw new GmSSLException("Unsupported block cipher mode: " + mode);
    }

    private void updateStream(byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset) {
        if (streamCipher == null) {
            throw new GmSSLException("Unsupported stream block cipher mode: " + mode);
        }

        streamCipher.update(input, inputOffset, inputLength, output, outputOffset);
    }

    private StreamCipher createStreamCipher(String mode, BlockEngine engine, int blockSize, byte[] iv) {
        if (CTR.equals(mode)) {
            return new CtrBlockStreamCipher(engine, blockSize, iv);
        }
        if (OFB.equals(mode)) {
            return new OfbBlockStreamCipher(engine, blockSize, iv);
        }
        if (CFB.equals(mode)) {
            return new CfbBlockStreamCipher(engine, blockSize, iv, forEncryption);
        }

        throw new GmSSLException("Unsupported stream block cipher mode: " + mode);
    }

    private int updateOutputSize(int inputLength) {
        if (isStreamMode()) {
            return inputLength;
        }

        int blockSize = blockSize();
        int total = bufferLen + inputLength;
        int blocks = total / blockSize;

        if (!forEncryption && isPkcs7Padding()
                && blocks > 0 && total % blockSize == 0) {
            blocks--;
        }

        return blocks * blockSize;
    }

    private int blockSize() {
        return meta.blockSize();
    }

    private boolean isNoPadding() {
        return NO_PADDING.equals(padding);
    }

    private boolean isPkcs7Padding() {
        return PKCS7_PADDING.equals(padding);
    }

    private boolean isStreamMode() {
        return CTR.equals(mode) || OFB.equals(mode) || CFB.equals(mode);
    }

    private void checkKey(byte[] key) {
        if (key == null || !meta.supportsKeySize(key.length)) {
            throw new GmSSLException("Invalid block cipher key");
        }
    }

    private void checkIv(String mode, byte[] iv) {
        if (ECB.equals(mode)) {
            if (iv != null && iv.length != 0) {
                throw new GmSSLException("Invalid ECB IV");
            }
            return;
        }

        if (iv == null || iv.length != meta.blockSize()) {
            throw new GmSSLException("Invalid block cipher IV");
        }
    }

    private static void checkMode(String mode) {
        if (!ECB.equals(mode)
                && !CBC.equals(mode)
                && !CTR.equals(mode)
                && !OFB.equals(mode)
                && !CFB.equals(mode)) {
            throw new GmSSLException("Unsupported block cipher mode: " + mode);
        }
    }

    private static void checkPadding(String mode, String padding) {
        if (!NO_PADDING.equals(padding) && !PKCS7_PADDING.equals(padding)) {
            throw new GmSSLException("Unsupported block cipher padding: " + padding);
        }
        if ((CTR.equals(mode) || OFB.equals(mode) || CFB.equals(mode))
                && !NO_PADDING.equals(padding)) {
            throw new GmSSLException("Invalid stream block cipher padding");
        }
    }

    private void checkInitialized() {
        if (!initialized) {
            throw new GmSSLException("Block cipher not initialized");
        }
    }

    private void checkNotFinished() {
        if (finished) {
            throw new GmSSLException("Block cipher already finalized");
        }
    }

    private static void xor16(byte[] input, int inputOffset, byte[] mask, byte[] output, int outputOffset) {
        putLongBE(output, outputOffset,
                getLongBE(input, inputOffset) ^ getLongBE(mask, 0));
        putLongBE(output, outputOffset + 8,
                getLongBE(input, inputOffset + 8) ^ getLongBE(mask, 8));
    }

    private void processCbcDecryptBlocks(byte[] input, int inputOffset,
                                         int blocks,
                                         byte[] output, int outputOffset) {
        int blockSize = blockSize();
        int processed = 0;

        while (processed < blocks) {
            int batchBlocks = Math.min(CBC_BATCH_BLOCKS, blocks - processed);
            int batchBytes = batchBlocks * blockSize;

            engine.cryptBlocks(input, inputOffset, cbcBatch, 0, blockSize, batchBlocks);

            for (int i = 0; i < batchBlocks; i++) {
                int inBlock = inputOffset + i * blockSize;
                int decBlock = i * blockSize;
                int outBlock = outputOffset + i * blockSize;

                System.arraycopy(input, inBlock, tmpBlock2, 0, blockSize);

                if (blockSize == 16) {
                    xor16(cbcBatch, decBlock, chain, output, outBlock);
                } else {
                    for (int j = 0; j < blockSize; j++) {
                        output[outBlock + j] = (byte) (cbcBatch[decBlock + j] ^ chain[j]);
                    }
                }

                System.arraycopy(tmpBlock2, 0, chain, 0, blockSize);
            }

            inputOffset += batchBytes;
            outputOffset += batchBytes;
            processed += batchBlocks;
        }
    }
}
