package org.yuaniho.crypto.cipher.block;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;

import javax.crypto.ShortBufferException;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;

import static org.yuaniho.tag.ModeTag.Block.CBC;
import static org.yuaniho.tag.ModeTag.Block.CFB;
import static org.yuaniho.tag.ModeTag.Block.CTR;
import static org.yuaniho.tag.ModeTag.Block.ECB;
import static org.yuaniho.tag.ModeTag.Block.GCM;
import static org.yuaniho.tag.ModeTag.Block.NO_PADDING;
import static org.yuaniho.tag.ModeTag.Block.OFB;
import static org.yuaniho.tag.ModeTag.Block.PKCS7_PADDING;

/**
 * JDK block cipher adapter
 */
final class JdkBlockCipher implements BlockCipher {
    private final BlockCipherMeta meta;
    private boolean forEncryption;
    private String mode;
    private String padding;
    private int tagBits;
    private byte[] key;
    private byte[] iv;
    private javax.crypto.Cipher cipher;
    private boolean initialized;
    private boolean finished;
    private boolean aadFinished;

    JdkBlockCipher(BlockCipherMeta meta) {
        if (meta == null) {
            throw new GmSSLException("Invalid block cipher metadata");
        }
        this.meta = meta;
    }

    @Override
    public BlockCipherMeta meta() {
        return meta;
    }

    @Override
    public void init(boolean forEncryption, String mode, String padding, byte[] key, byte[] iv) {
        checkMode(mode);
        init0(forEncryption, mode, padding, key, iv, 0);
    }

    @Override
    public void init(boolean forEncryption, String mode, String padding,
                     byte[] key, byte[] iv, int tagBits) {
        checkAeadMode(mode);
        checkTagBits(tagBits);
        init0(forEncryption, mode, padding, key, iv, tagBits);
    }

    private void init0(boolean forEncryption, String mode, String padding,
                       byte[] key, byte[] iv, int tagBits) {
        checkPadding(mode, padding);
        checkKey(key);
        checkIv(mode, iv);

        Bytes.clear(this.key);
        Bytes.clear(this.iv);

        this.forEncryption = forEncryption;
        this.mode = mode;
        this.padding = padding;
        this.tagBits = tagBits;
        this.key = Bytes.copy(key);
        this.iv = Bytes.copy(iv);
        this.initialized = true;
        this.finished = false;
        this.aadFinished = false;
        initCipher();
    }

    @Override
    public void updateAAD(byte[] input, int offset, int length) {
        checkInitialized();
        checkNotFinished();
        checkGcmMode();
        if (aadFinished) {
            throw new GmSSLException("Additional authenticated data already finalized");
        }
        Bytes.checkRange(input, offset, length);

        try {
            cipher.updateAAD(input, offset, length);
        } catch (IllegalStateException e) {
            throw new GmSSLException("Invalid additional authenticated data state", e);
        }
    }

    @Override
    public int outputSize(int inputLength) {
        checkInitialized();
        if (inputLength < 0) {
            throw new GmSSLException("Invalid block cipher input length");
        }
        return cipher.getOutputSize(inputLength);
    }

    @Override
    public int update(byte[] input, int inputOffset, int inputLength, byte[] output, int outputOffset) {
        checkInitialized();
        checkNotFinished();
        Bytes.checkRange(input, inputOffset, inputLength);
        checkOutputOffset(output, outputOffset);

        try {
            aadFinished = true;
            return cipher.update(input, inputOffset, inputLength, output, outputOffset);
        } catch (ShortBufferException e) {
            throw new GmSSLException("Output buffer too small", e);
        }
    }

    @Override
    public int doFinal(byte[] output, int outputOffset) {
        checkInitialized();
        checkNotFinished();
        checkOutputOffset(output, outputOffset);

        try {
            aadFinished = true;
            int written = cipher.doFinal(output, outputOffset);
            finished = true;
            return written;
        } catch (GeneralSecurityException e) {
            throw new GmSSLException("Block cipher finalization failed", e);
        }
    }

    @Override
    public void reset() {
        checkInitialized();
        finished = false;
        aadFinished = false;
        initCipher();
    }

    private void initCipher() {
        try {
            cipher = javax.crypto.Cipher.getInstance(jdkTransformation());
            int cipherMode = forEncryption ? javax.crypto.Cipher.ENCRYPT_MODE : javax.crypto.Cipher.DECRYPT_MODE;
            SecretKeySpec keySpec = new SecretKeySpec(key, meta.algorithm());

            if (ECB.equals(mode)) {
                cipher.init(cipherMode, keySpec);
            } else if (GCM.equals(mode)) {
                cipher.init(cipherMode, keySpec, new GCMParameterSpec(tagBits, iv));
            } else {
                cipher.init(cipherMode, keySpec, new IvParameterSpec(iv));
            }
        } catch (GeneralSecurityException e) {
            throw new GmSSLException("JDK block cipher initialization failed", e);
        }
    }

    private String jdkTransformation() {
        String jdkPadding = GCM.equals(mode) || NO_PADDING.equals(padding) ? padding : "PKCS5Padding";
        return meta.algorithm() + "/" + mode + "/" + jdkPadding;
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

        if (GCM.equals(mode)) {
            if (iv == null || iv.length == 0) {
                throw new GmSSLException("Invalid GCM IV");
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

    private static void checkAeadMode(String mode) {
        if (!GCM.equals(mode)) {
            throw new GmSSLException("Unsupported AEAD block cipher mode: " + mode);
        }
    }

    private static void checkPadding(String mode, String padding) {
        if (!NO_PADDING.equals(padding) && !PKCS7_PADDING.equals(padding)) {
            throw new GmSSLException("Unsupported block cipher padding: " + padding);
        }
        if (GCM.equals(mode) && !NO_PADDING.equals(padding)) {
            throw new GmSSLException("Invalid GCM padding");
        }
        if ((CTR.equals(mode) || OFB.equals(mode) || CFB.equals(mode))
                && !NO_PADDING.equals(padding)) {
            throw new GmSSLException("Invalid stream block cipher padding");
        }
    }

    private static void checkTagBits(int tagBits) {
        if (tagBits != 96 && tagBits != 104 && tagBits != 112
                && tagBits != 120 && tagBits != 128) {
            throw new GmSSLException("Invalid GCM tag length");
        }
    }

    private static void checkOutputOffset(byte[] output, int outputOffset) {
        if (output == null || outputOffset < 0 || outputOffset > output.length) {
            throw new GmSSLException("Invalid output range");
        }
    }

    private void checkInitialized() {
        if (!initialized) {
            throw new GmSSLException("Block cipher not initialized");
        }
    }

    private void checkGcmMode() {
        if (!GCM.equals(mode)) {
            throw new GmSSLException("Unsupported additional authenticated data");
        }
    }

    private void checkNotFinished() {
        if (finished) {
            throw new GmSSLException("Block cipher already finalized");
        }
    }
}
