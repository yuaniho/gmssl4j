package org.yuaniho.core;

import java.util.Arrays;

/**
 * zero-copy view of a byte array range
 * <p></p>
 * used to replace C/C++ style byte buffer parameters such as
 * {@code const uint8_t *data} and {@code size_t datalen}
 */
public record ByteSlice(
        byte[] data,
        int offset,
        int length) {
    public ByteSlice {
        if (data == null || offset < 0 || length < 0 || offset > data.length - length) {
            throw new GmSSLException("Invalid byte slice");
        }
    }

    public boolean isEmpty() {
        return length == 0;
    }

    public int end() {
        return offset + length;
    }

    public byte byteAt(int index) {
        if (index < 0 || index >= length) {
            throw new GmSSLException("ByteSlice index out of range");
        }
        return data[offset + index];
    }

    public int uint8At(int index) {
        return byteAt(index) & 0xff;
    }

    public byte[] copy() {
        return Arrays.copyOfRange(data, offset, offset + length);
    }

    public ByteReader reader() {
        return new ByteReader(data, offset, length);
    }
}
