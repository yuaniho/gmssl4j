package org.yuaniho.crypto.cipher.stream;

public interface StreamKeyGenerator {
    void generateStreamKey(byte[] out, int offset, int len);
}
