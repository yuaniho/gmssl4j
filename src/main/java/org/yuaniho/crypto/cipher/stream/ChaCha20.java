package org.yuaniho.crypto.cipher.stream;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.SecureRandoms;

import javax.crypto.Cipher;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class ChaCha20 {
    private static final int KEY_SIZE = 32;
    private static final int NONCE_SIZE = 12;

    private byte[] key;
    private byte[] nonce;
    private int counter;
    private Cipher cipher;
    private final int mode;

    public ChaCha20(
            byte[] key,
            byte[] nonce,
            int counter,
            int mode) {
        this.key = checkKey(key);
        this.nonce = checkNonce(nonce);
        this.counter = counter;
        this.mode = checkMode(mode);
        reset();
    }

    public byte[] update(byte[] in, int inOff, int len) {
        Bytes.checkRange(in, inOff, len);
        try {
            return cipher.update(in, inOff, len);
        } catch (Exception e) {
            throw new GmSSLException(e.getMessage(), e);
        }
    }

    public byte[] update(byte[] in) {
        try {
            return update(in, 0, in.length);
        } catch (Exception e) {
            throw new GmSSLException(e.getMessage(), e);
        }
    }

    public void reset(byte[] key, byte[] nonce, int counter) {
        clear();
        this.key = checkKey(key);
        this.nonce = checkNonce(nonce);
        this.counter = counter;
        reset();
    }



    public void clear() {
        Bytes.clear(key);
        Bytes.clear(nonce);
        cipher = null;
    }

    private void reset() {
        try {
            cipher = null;
            cipher = Cipher.getInstance("ChaCha20");
            SecretKeySpec keySpec = new SecretKeySpec(key, "ChaCha20");
            ChaCha20ParameterSpec paramSpec = new ChaCha20ParameterSpec(nonce, counter);
            cipher.init(mode, keySpec, paramSpec);
        } catch (Exception e) {
            throw new GmSSLException(e.getMessage(), e);
        }
    }

    private byte[] checkKey(byte[] key) {
        if(key == null || key.length != KEY_SIZE) {
            throw new GmSSLException("Invalid ChaCha20 key");
        }
        return Bytes.copy(key);
    }

    private byte[] checkNonce(byte[] nonce) {
        if(nonce == null || nonce.length != NONCE_SIZE) {
            throw new GmSSLException("Invalid ChaCha20 nonce");
        }
        return Bytes.copy(nonce);
    }

    private int checkMode(int mode) {
        if(mode != Cipher.ENCRYPT_MODE && mode != Cipher.DECRYPT_MODE) {
            throw new GmSSLException("Invalid ChaCha20 mode");
        }
        return mode;
    }
}
