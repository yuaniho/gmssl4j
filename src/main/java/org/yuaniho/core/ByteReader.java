package org.yuaniho.core;

import java.util.Arrays;

import static org.yuaniho.core.Endian.*;

/**
 * sequential byte array reader with bounds checking
 * <p>
 * used to replace C/C++ style input pointer and length
 * parameters such as {@code uint8_t **in} and {@code size_t *inlen}
 */
public final class ByteReader {
    private final byte[] data;
    private final int start;
    private int offset;
    private final int end;

    public ByteReader(byte[] data) {
        this(data, 0, data.length);
    }

    public ByteReader(byte[] data, int offset, int length) {
        if (data == null || offset < 0 || length < 0 || offset > data.length - length) {
            throw new GmSSLException("Invalid input range");
        }
        this.data = data;
        this.start = offset;
        this.offset = offset;
        this.end = offset + length;
    }

    public byte[] array() {
        return data;
    }

    public int start() {
        return start;
    }

    public int position() {
        return offset;
    }

    public int relativePosition() {
        return offset - start;
    }

    public int end() {
        return end;
    }

    public int remaining() {
        return end - offset;
    }

    public boolean hasRemaining() {
        return offset < end;
    }

    public int peekUint8() {
        require(1);
        return data[offset] & 0xff;
    }

    public int readUint8() {
        require(1);
        return data[offset++] & 0xff;
    }

    public byte readByte() {
        require(1);
        return data[offset++];
    }

    public int readUint16BE() {
        require(2);
        int v = getUint16BE(data, offset);
        offset += 2;
        return v;
    }

    public int readUint32BE() {
        require(4);
        int v = getUint32BE(data, offset);
        offset += 4;
        return v;
    }

    public long readUint64BE() {
        require(8);
        long v = getUint64BE(data, offset);
        offset += 8;
        return v;
    }

    public byte[] readBytes(int len) {
        require(len);
        byte[] out = Arrays.copyOfRange(data, offset, offset + len);
        offset += len;
        return out;
    }

    public void readInto(byte[] out, int outOff, int len) {
        if (out == null || outOff < 0 || len < 0 || outOff > out.length - len) {
            throw new GmSSLException("Invalid output range");
        }
        require(len);
        System.arraycopy(data, offset, out, outOff, len);
        offset += len;
    }

    public ByteSlice readSlice(int len) {
        require(len);
        ByteSlice slice = new ByteSlice(data, offset, len);
        offset += len;
        return slice;
    }

    public long readRange(int len) {
        require(len);
        long range = ZeroCopyRange.pack(offset, len);
        offset += len;
        return range;
    }

    public void skip(int len) {
        require(len);
        offset += len;
    }

    public ByteReader subReader(int len) {
        require(len);
        ByteReader reader = new ByteReader(data, offset, len);
        offset += len;
        return reader;
    }

    public void requireFullyRead() {
        if (remaining() != 0) {
            throw new GmSSLException("Trailing data");
        }
    }

    private void require(int len) {
        if (len < 0 || remaining() < len) {
            throw new GmSSLException("Truncated data");
        }
    }
}
