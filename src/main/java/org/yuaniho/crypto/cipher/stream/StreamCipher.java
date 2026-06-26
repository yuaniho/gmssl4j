package org.yuaniho.crypto.cipher.stream;

import org.yuaniho.core.GmSSLException;

public interface StreamCipher {

    int update(byte[] in, int inOff, int len, byte[] out, int outOff);

    default byte[] update(byte[] in) {
        byte[] out = new byte[in.length];
        update(in, 0, in.length, out, 0);
        return out;
    }

    void reset();

    default void reset(byte[] key, byte[] nonce) {
        throw new GmSSLException("This cipher does not support this method");
    }

    default void reset(byte[] key, byte[] nonce, int counter) {
        throw new GmSSLException("This cipher does not support this method");
    }

    void clear();
}
