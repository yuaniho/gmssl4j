package org.yuaniho.crypto.cipher.block;

import org.yuaniho.core.GmSSLException;

import java.util.function.Supplier;

import static org.yuaniho.tag.ModeTag.Block.CCM;
import static org.yuaniho.tag.ModeTag.Block.GCM;

/**
 * generic block cipher implementation
 */
final class GenericBlockCipher implements BlockCipher {
    private final BlockCipherMeta meta;
    private final Supplier<BlockEngine> engineSupplier;
    private BlockCipherMode delegate;

    GenericBlockCipher(BlockCipherMeta meta, Supplier<BlockEngine> engineSupplier) {
        if (meta == null || engineSupplier == null) {
            throw new GmSSLException("Invalid block cipher metadata or engine supplier");
        }
        this.meta = meta;
        this.engineSupplier = engineSupplier;
    }

    @Override
    public BlockCipherMeta meta() {
        return meta;
    }

    @Override
    public void init(boolean forEncryption, String mode, String padding, byte[] key, byte[] iv) {
        if (isAeadMode(mode)) {
            throw new GmSSLException("AEAD block cipher mode requires an authentication tag length");
        }
        delegate = new StandardBlockCipherMode(meta, engineSupplier, forEncryption, mode, padding, key, iv);
    }

    @Override
    public void init(boolean forEncryption, String mode, String padding,
                     byte[] key, byte[] iv, int tagBits) {
        if (GCM.equals(mode)) {
            delegate = new GcmBlockCipherMode(meta, engineSupplier, forEncryption, padding, key, iv, tagBits);
            return;
        }
        if (CCM.equals(mode)) {
            delegate = new CcmBlockCipherMode(meta, engineSupplier, forEncryption, padding, key, iv, tagBits);
            return;
        }
        throw new GmSSLException("Unsupported AEAD block cipher mode: " + mode);
    }

    @Override
    public void updateAAD(byte[] input, int offset, int length) {
        checkedDelegate().updateAAD(input, offset, length);
    }

    @Override
    public int outputSize(int inputLength) {
        return checkedDelegate().outputSize(inputLength);
    }

    @Override
    public int update(byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset) {
        return checkedDelegate().update(input, inputOffset, inputLength, output, outputOffset);
    }

    @Override
    public int doFinal(byte[] output, int outputOffset) {
        return checkedDelegate().doFinal(output, outputOffset);
    }

    @Override
    public void reset() {
        checkedDelegate().reset();
    }

    private BlockCipherMode checkedDelegate() {
        if (delegate == null) {
            throw new GmSSLException("Block cipher not initialized");
        }
        return delegate;
    }

    private static boolean isAeadMode(String mode) {
        return GCM.equals(mode) || CCM.equals(mode);
    }
}
