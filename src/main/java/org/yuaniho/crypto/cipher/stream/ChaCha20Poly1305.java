package org.yuaniho.crypto.cipher.stream;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class ChaCha20Poly1305 {
    private static final int KEY_SIZE = 32;
    private static final int NONCE_SIZE = 12;

    private Cipher cipher;
    private final int mode;
    private byte[] key;
    private byte[] nonce;
    private boolean finished;

    public ChaCha20Poly1305(
            byte[] key,
            byte[] nonce,
            int mode
    ) {
        this.key = checkKey(key);
        this.nonce = checkNonce(nonce);
        this.mode = checkMode(mode);
        reset();
    }

    public void updateAAD(byte[] aad, int off, int len) {
        checkStatus();
        Bytes.checkRange(aad, off, len);
        if(len > 0) {
            cipher.updateAAD(aad, off, len);
        }
    }

    public void updateAAD(byte[] aad) {
        updateAAD(aad, 0, aad.length);
    }

    public byte[] update(
            byte[] data,
            int offset,
            int length
    ) {
        checkStatus();
        Bytes.checkRange(data, offset, length);
        return cipher.update(data, offset, length);
    }

    public byte[] update(byte[] data) {
        return update(data, 0, data.length);
    }

    public byte[] doFinal() {
        try {
            checkStatus();
            finished = true;
            return cipher.doFinal();
        } catch (AEADBadTagException ex) {
            throw new GmSSLException("ChaCha20-Poly1305 authentication failed", ex);
        } catch (Exception ex) {
            throw new GmSSLException(ex.getMessage(), ex);
        }
    }

    public byte[] doFinal(byte[] data, int offset, int length) {
        Bytes.checkRange(data, offset, length);
        try {
            checkStatus();
            finished = true;
            return cipher.doFinal(data, offset, length);
        } catch (AEADBadTagException ex) {
            throw new GmSSLException("ChaCha20-Poly1305 authentication failed", ex);
        } catch (Exception ex) {
            throw new GmSSLException(ex.getMessage(), ex);
        }
    }

    public byte[] doFinal(byte[] data) {
        if (data == null) {
            throw new GmSSLException("Invalid input data");
        }
        return doFinal(data, 0, data.length);
    }

    public void reset(
            byte[] key,
            byte[] nonce
    ) {
        this.key = checkKey(key);
        this.nonce = checkNonce(nonce);
        reset();
    }

    private void reset() {
        try {
            cipher = null;
            SecretKeySpec keySpec = new SecretKeySpec(key, "ChaCha20");
            IvParameterSpec iv = new IvParameterSpec(nonce);
            cipher = Cipher.getInstance("ChaCha20-Poly1305");
            cipher.init(mode, keySpec, iv);
            finished = false;
        } catch (Exception ex) {
            throw new GmSSLException(ex.getMessage(), ex);
        }
    }

    private byte[] checkKey(byte[] key) {
        if(key == null || key.length != KEY_SIZE) {
            throw new GmSSLException("Invalid ChaCha20-Poly1305 key");
        }
        return Bytes.copy(key);
    }

    private byte[] checkNonce(byte[] nonce) {
        if(nonce == null || nonce.length != NONCE_SIZE) {
            throw new GmSSLException("Invalid ChaCha20-Poly1305 nonce");
        }
        return Bytes.copy(nonce);
    }

    private int checkMode(int mode) {
        if(mode != Cipher.ENCRYPT_MODE && mode != Cipher.DECRYPT_MODE) {
            throw new GmSSLException("Invalid ChaCha20-Poly1305 mode");
        }
        return mode;
    }

    private void checkStatus() {
        if(finished) {
            throw new GmSSLException("Please reset ChaCha20-Poly1305 state machine key, nonce, aad");
        }
    }
}


