package org.yuaniho.crypto.cipher.block;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;

import java.util.Arrays;

final class BlockCipherBuffer {
    private byte[] buffer = new byte[0];
    private int length;

    int length() {
        return length;
    }

    byte[] getBuffer() {
        return buffer;
    }

    void append(byte[] input, int offset, int inputLength) {
        Bytes.checkRange(input, offset, inputLength);
        ensureCapacity(inputLength);
        System.arraycopy(input, offset, buffer, length, inputLength);
        length += inputLength;
    }

    byte[] copy() {
        return Arrays.copyOf(buffer, length);
    }

    void clear() {
        Bytes.clear(buffer);
        buffer = new byte[0];
        length = 0;
    }

    private void ensureCapacity(int inputLength) {
        if (inputLength == 0) {
            return;
        }

        long required = (long) length + inputLength;
        if (required > Integer.MAX_VALUE) {
            throw new GmSSLException("Block cipher input too large");
        }

        if (required <= buffer.length) {
            return;
        }

        int newLength = buffer.length == 0 ? 32 : buffer.length;
        while (newLength < required) {
            newLength <<= 1;
            if (newLength <= 0) {
                newLength = (int) required;
                break;
            }
        }

        buffer = Arrays.copyOf(buffer, newLength);
    }
}
