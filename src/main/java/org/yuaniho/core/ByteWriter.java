package org.yuaniho.core;

import static org.yuaniho.core.Unsigned.*;
import static org.yuaniho.core.Endian.*;

/**
 * sequential byte array writer with bounds checking
 * <p>
 * used to replace C/C++ style output pointer and length
 * parameters such as {@code uint8_t **out} and {@code size_t *outlen}
 */
public final class ByteWriter {
    private final byte[] out;
    private final int start;
    private int offset;
    private final int end;

    public ByteWriter(byte[] out) {
        this(out, 0, out.length);
    }

    public ByteWriter(byte[] out, int offset) {
        this(out, offset, out.length - offset);
    }

    public ByteWriter(byte[] out, int offset, int length) {
        if (out == null || offset < 0 || length < 0 || offset > out.length - length) {
            throw new GmSSLException("Invalid output range");
        }
        this.out = out;
        this.start = offset;
        this.offset = offset;
        this.end = offset + length;
    }

    public byte[] array() {
        return out;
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

    public int written() {
        return offset - start;
    }

    public int remaining() {
        return end - offset;
    }

    public void writeUint8(int v) {
        checkUint8(v);
        require(1);
        out[offset++] = (byte) v;
    }

    public void writeByte(byte v) {
        require(1);
        out[offset++] = v;
    }

    public void writeUint16BE(int v) {
        checkUint16(v);
        require(2);
        putUint16BE(out, offset, v);
        offset += 2;
    }

    public void writeU32BE(int v) {
        require(4);
        putUint32BE(out, offset, v);
        offset += 4;
    }

    public void writeU64BE(long v) {
        require(8);
        putUint64BE(out, offset, v);
        offset += 8;
    }

    public void writeBytes(byte[] data) {
        if (data == null) {
            throw new GmSSLException("Null input data");
        }
        writeBytes(data, 0, data.length);
    }

    public void writeBytes(byte[] data, int off, int len) {
        if (data == null || off < 0 || len < 0 || off > data.length - len) {
            throw new GmSSLException("Invalid input range");
        }
        require(len);
        System.arraycopy(data, off, out, offset, len);
        offset += len;
    }

    public void writeSlice(ByteSlice slice) {
        if (slice == null) {
            throw new GmSSLException("Null byte slice");
        }
        writeBytes(slice.data(), slice.offset(), slice.length());
    }

    public void fill(int value, int len) {
        checkUint8(value);
        require(len);
        for (int i = 0; i < len; i++) {
            out[offset++] = (byte) value;
        }
    }

    public void requireFullyWritten() {
        if (remaining() != 0) {
            throw new GmSSLException("Output buffer not fully written");
        }
    }

    private void require(int len) {
        if (len < 0 || remaining() < len) {
            throw new GmSSLException("Output buffer too small");
        }
    }
}
