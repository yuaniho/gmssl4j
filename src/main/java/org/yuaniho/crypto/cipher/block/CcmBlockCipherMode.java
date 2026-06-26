package org.yuaniho.crypto.cipher.block;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.ConstantTime;
import org.yuaniho.core.GmSSLException;

import java.util.function.Supplier;

import static org.yuaniho.tag.ModeTag.Block.NO_PADDING;

final class CcmBlockCipherMode implements BlockCipherMode {
    private static final int BLOCK_SIZE = 16;
    private static final int MIN_NONCE_BYTES = 7;
    private static final int MAX_NONCE_BYTES = 13;
    private static final int MIN_TAG_BYTES = 4;
    private static final int MAX_TAG_BYTES = 16;

    private final BlockCipherMeta meta;
    private final Supplier<BlockEngine> engineSupplier;
    private final boolean forEncryption;
    private final byte[] key;
    private final byte[] nonce;
    private final int tagBytes;
    private final int lengthBytes;
    private final BlockCipherBuffer aad = new BlockCipherBuffer();
    private final BlockCipherBuffer input = new BlockCipherBuffer();
    private boolean dataStarted;
    private boolean finished;

    CcmBlockCipherMode(BlockCipherMeta meta, Supplier<BlockEngine> engineSupplier,
                       boolean forEncryption, String padding, byte[] key, byte[] nonce, int tagBits) {
        if (meta == null || engineSupplier == null) {
            throw new GmSSLException("Invalid CCM block cipher metadata or engine supplier");
        }
        if (meta.blockSize() != BLOCK_SIZE) {
            throw new GmSSLException("CCM requires a 128-bit block cipher");
        }
        if (!NO_PADDING.equals(padding)) {
            throw new GmSSLException("Invalid CCM padding");
        }
        if (key == null || !meta.supportsKeySize(key.length)) {
            throw new GmSSLException("Invalid CCM key");
        }
        if (nonce == null || nonce.length < MIN_NONCE_BYTES || nonce.length > MAX_NONCE_BYTES) {
            throw new GmSSLException("Invalid CCM nonce");
        }

        this.meta = meta;
        this.engineSupplier = engineSupplier;
        this.forEncryption = forEncryption;
        this.key = Bytes.copy(key);
        this.nonce = Bytes.copy(nonce);
        this.tagBytes = tagBytes(tagBits);
        this.lengthBytes = 15 - nonce.length;
    }

    @Override
    public void updateAAD(byte[] input, int offset, int length) {
        checkNotFinished();
        if (dataStarted) {
            throw new GmSSLException("Additional authenticated data must be supplied before cipher data");
        }
        aad.append(input, offset, length);
    }

    @Override
    public int outputSize(int inputLength) {
        if (inputLength < 0) {
            throw new GmSSLException("Invalid CCM input length");
        }

        int total = checkedTotal(inputLength);
        if (forEncryption) {
            return checkedOutputSize(total, tagBytes);
        }
        return Math.max(0, total - tagBytes);
    }

    @Override
    public int update(byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset) {
        checkNotFinished();
        Bytes.checkRange(input, inputOffset, inputLength);
        Bytes.checkRange(output, outputOffset, 0);

        if (inputLength > 0) {
            dataStarted = true;
            this.input.append(input, inputOffset, inputLength);
        }
        return 0;
    }

    @Override
    public int doFinal(byte[] output, int outputOffset) {
        checkNotFinished();

        byte[] aadData = null;
        byte[] inputData = null;
        try {
            aadData = aad.copy();
            inputData = input.copy();
            int outputLength = finalOutputSize(inputData.length);
            Bytes.checkRange(output, outputOffset, outputLength);

            if (forEncryption) {
                encrypt(aadData, inputData, output, outputOffset);
            } else {
                decrypt(aadData, inputData, output, outputOffset);
            }
            finished = true;
            return outputLength;
        } finally {
            Bytes.clear(aadData);
            Bytes.clear(inputData);
        }
    }

    @Override
    public void reset() {
        aad.clear();
        input.clear();
        dataStarted = false;
        finished = false;
    }

    private void encrypt(byte[] aadData, byte[] plaintext, byte[] output, int outputOffset) {
        checkMessageLength(plaintext.length);

        BlockEngine engine = newEncryptionEngine();
        CcmCbcMac mac = null;
        try {
            mac = initMac(engine, aadData, plaintext.length);
            ctrCryptAndMac(engine, mac, true, plaintext, 0, plaintext.length, output, outputOffset);
            writeTag(engine, mac, output, outputOffset + plaintext.length);
        } finally {
            clear(mac);
        }
    }

    private void decrypt(byte[] aadData, byte[] inputData, byte[] output, int outputOffset) {
        if (inputData.length < tagBytes) {
            throw new GmSSLException("Invalid CCM input");
        }

        BlockEngine engine = newEncryptionEngine();
        byte[] plaintext = null;
        CcmCbcMac mac = null;
        byte[] actualTag = null;
        try {
            int ciphertextLength = inputData.length - tagBytes;
            checkMessageLength(ciphertextLength);

            plaintext = new byte[ciphertextLength];
            mac = initMac(engine, aadData, ciphertextLength);
            ctrCryptAndMac(engine, mac, false, inputData, 0, ciphertextLength, plaintext, 0);
            actualTag = new byte[tagBytes];
            writeTag(engine, mac, actualTag, 0);

            if (!ConstantTime.equals(actualTag, 0, inputData, ciphertextLength, tagBytes)) {
                throw new GmSSLException("Invalid CCM tag");
            }

            System.arraycopy(plaintext, 0, output, outputOffset, plaintext.length);
        } finally {
            clear(mac);
            Bytes.clear(plaintext);
            Bytes.clear(actualTag);
        }
    }

    private CcmCbcMac initMac(BlockEngine engine, byte[] aadData, int plaintextLength) {
        CcmCbcMac mac = new CcmCbcMac(engine);
        byte[] b0 = null;
        byte[] aadLength = null;
        boolean success = false;
        try {
            b0 = b0(plaintextLength, aadData.length);
            mac.update(b0, 0, b0.length);

            if (aadData.length > 0) {
                aadLength = aadLength(aadData.length);
                mac.update(aadLength, 0, aadLength.length);
                mac.update(aadData, 0, aadData.length);
                mac.padBlock();
            }

            success = true;
            return mac;
        } finally {
            if (!success) {
                mac.clear();
            }
            Bytes.clear(b0);
            Bytes.clear(aadLength);
        }
    }

    private void writeTag(BlockEngine engine, CcmCbcMac mac, byte[] output, int outputOffset) {
        byte[] macBlock = new byte[BLOCK_SIZE];
        byte[] s0 = new byte[BLOCK_SIZE];
        byte[] counter = null;
        try {
            mac.doFinal(macBlock, 0);
            counter = counterBlock(0);
            engine.cryptBlock(counter, 0, s0, 0);
            for (int i = 0; i < tagBytes; i++) {
                output[outputOffset + i] = (byte) (macBlock[i] ^ s0[i]);
            }
        } finally {
            Bytes.clear(macBlock);
            Bytes.clear(s0);
            Bytes.clear(counter);
        }
    }

    private void ctrCryptAndMac(BlockEngine engine, CcmCbcMac mac, boolean macInput,
                                byte[] inputData, int inputOffset, int inputLength,
                                byte[] output, int outputOffset) {
        byte[] counter = counterBlock(1);
        byte[] keyStream = new byte[BLOCK_SIZE];

        try {
            int offset = 0;
            while (offset < inputLength) {
                engine.cryptBlock(counter, 0, keyStream, 0);
                int length = Math.min(BLOCK_SIZE, inputLength - offset);
                if (macInput) {
                    mac.update(inputData, inputOffset + offset, length);
                }
                for (int i = 0; i < length; i++) {
                    output[outputOffset + offset + i] =
                            (byte) (inputData[inputOffset + offset + i] ^ keyStream[i]);
                }
                if (!macInput) {
                    mac.update(output, outputOffset + offset, length);
                }
                offset += length;
                incrementCounter(counter);
            }
        } finally {
            Bytes.clear(counter);
            Bytes.clear(keyStream);
        }
    }

    private static void clear(CcmCbcMac mac) {
        if (mac != null) {
            mac.clear();
        }
    }

    private byte[] b0(int plaintextLength, int aadLength) {
        byte[] block = new byte[BLOCK_SIZE];
        int flags = (lengthBytes - 1) & 0x07;
        flags |= ((tagBytes - 2) / 2) << 3;
        if (aadLength > 0) {
            flags |= 1 << 6;
        }

        block[0] = (byte) flags;
        System.arraycopy(nonce, 0, block, 1, nonce.length);
        putLength(plaintextLength, lengthBytes, block, 1 + nonce.length);
        return block;
    }

    private byte[] counterBlock(long counter) {
        byte[] block = new byte[BLOCK_SIZE];
        block[0] = (byte) ((lengthBytes - 1) & 0x07);
        System.arraycopy(nonce, 0, block, 1, nonce.length);
        putLength(counter, lengthBytes, block, 1 + nonce.length);
        return block;
    }

    private byte[] aadLength(int aadLength) {
        if (aadLength < 0xff00) {
            byte[] encoded = new byte[2];
            putLength(aadLength, 2, encoded, 0);
            return encoded;
        }

        byte[] encoded = new byte[6];
        encoded[0] = (byte) 0xff;
        encoded[1] = (byte) 0xfe;
        putLength(aadLength, 4, encoded, 2);
        return encoded;
    }

    private BlockEngine newEncryptionEngine() {
        BlockEngine engine = engineSupplier.get();
        if (engine == null) {
            throw new GmSSLException("Invalid CCM block cipher engine for " + meta.algorithm());
        }
        engine.init(true, key);
        return engine;
    }

    private int checkedTotal(int inputLength) {
        long total = (long) input.length() + inputLength;
        if (total > Integer.MAX_VALUE) {
            throw new GmSSLException("CCM input too large");
        }
        return (int) total;
    }

    private int finalOutputSize(int inputLength) {
        if (forEncryption) {
            return checkedOutputSize(inputLength, tagBytes);
        }
        if (inputLength < tagBytes) {
            throw new GmSSLException("Invalid CCM input");
        }
        return inputLength - tagBytes;
    }

    private static int checkedOutputSize(int inputLength, int tagBytes) {
        long outputSize = (long) inputLength + tagBytes;
        if (outputSize > Integer.MAX_VALUE) {
            throw new GmSSLException("CCM output too large");
        }
        return (int) outputSize;
    }

    private void checkMessageLength(int length) {
        if (lengthBytes < 4) {
            long limit = 1L << (lengthBytes * 8);
            if (length >= limit) {
                throw new GmSSLException("CCM input too large for nonce length");
            }
        }
    }

    private static int tagBytes(int tagBits) {
        if (tagBits % 8 != 0) {
            throw new GmSSLException("Invalid CCM tag length");
        }

        int tagBytes = tagBits / 8;
        if (tagBytes < MIN_TAG_BYTES || tagBytes > MAX_TAG_BYTES || (tagBytes & 1) != 0) {
            throw new GmSSLException("Invalid CCM tag length");
        }
        return tagBytes;
    }

    private void incrementCounter(byte[] counter) {
        for (int i = counter.length - 1; i >= counter.length - lengthBytes; i--) {
            counter[i]++;
            if (counter[i] != 0) {
                return;
            }
        }
    }

    private static void putLength(long value, int length, byte[] output, int offset) {
        Bytes.checkRange(output, offset, length);
        for (int i = length - 1; i >= 0; i--) {
            output[offset + i] = (byte) value;
            value >>>= 8;
        }
    }

    private void checkNotFinished() {
        if (finished) {
            throw new GmSSLException("CCM block cipher already finalized");
        }
    }
}
