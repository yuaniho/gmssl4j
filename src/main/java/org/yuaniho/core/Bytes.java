package org.yuaniho.core;

import java.util.Arrays;

/**
 * GmSSL byte array util
 */
public final class Bytes {
    private Bytes() {}

    /**
     * checks whether the specified byte array range is valid
     *
     * @param data the byte array
     * @param offset the start offset
     * @param length the number of bytes in the range
     * @throws GmSSLException if the array is null or the range is invalid
     */
    public static void checkRange(byte[] data, int offset, int length) {
        if (data == null || offset < 0 || length < 0 || offset > data.length - length) {
            throw new GmSSLException("Invalid byte range");
        }
    }

    /**
     * return a copy of the given byte array
     *
     * @param data the byte array to copy
     * @return a new copy of the input array, or {@code null} if the input is {@code null}
     */
    public static byte[] copy(byte[] data) {
        if (data == null) {
            return null;
        }
        return Arrays.copyOf(data, data.length);
    }

    /**
     * copy the specified range of a byte array
     *
     * @param data the source byte array
     * @param offset the start offset
     * @param length the number of bytes to copy
     * @return a new byte array containing the copied range
     * @throws GmSSLException if the input range is invalid
     */
    public static byte[] copyOfRange(byte[] data, int offset, int length) {
        checkRange(data, offset, length);
        return Arrays.copyOfRange(data, offset, offset + length);
    }

    /**
     * concat two byte arrays
     *
     * @param a the first byte array
     * @param b the second byte array
     * @return a new byte array containing {@code a || b}
     * @throws GmSSLException if either input array is null
     */
    public static byte[] concat(byte[] a, byte[] b) {
        if (a == null || b == null) {
            throw new GmSSLException("Null input data");
        }
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    /**
     * concat three byte arrays
     *
     * @param a the first byte array
     * @param b the second byte array
     * @param c the third byte array
     * @return a new byte array containing {@code a || b || c}
     * @throws GmSSLException if any input array is null
     */
    public static byte[] concat(byte[] a, byte[] b, byte[] c) {
        if (a == null || b == null || c == null) {
            throw new GmSSLException("Null input data");
        }
        byte[] out = new byte[a.length + b.length + c.length];
        int off = 0;
        System.arraycopy(a, 0, out, off, a.length);
        off += a.length;
        System.arraycopy(b, 0, out, off, b.length);
        off += b.length;
        System.arraycopy(c, 0, out, off, c.length);
        return out;
    }

    /**
     * concat multiple byte arrays
     *
     * @param arrays the byte arrays
     * @return a new byte array containing all input arrays in order
     * @throws GmSSLException if arrays or any input array is null,
     * or the total length is too large
     */
    public static byte[] concat(byte[]... arrays) {
        if (arrays == null) {
            throw new GmSSLException("Null input data");
        }

        long len = 0;
        for (byte[] array : arrays) {
            if (array == null) {
                throw new GmSSLException("Null input data");
            }
            len += array.length;
            if (len > Integer.MAX_VALUE) {
                throw new GmSSLException("Input data too large");
            }
        }

        byte[] out = new byte[(int) len];
        int off = 0;

        for (byte[] array : arrays) {
            System.arraycopy(array, 0, out, off, array.length);
            off += array.length;
        }

        return out;
    }

    /**
     * xor two byte arrays with the same length.
     *
     * @param a the first byte array
     * @param b the second byte array
     * @return a new byte array containing {@code a xor b}
     * @throws GmSSLException if either input array is null or lengths are different
     */
    public static byte[] xor(byte[] a, byte[] b) {
        if (a == null || b == null) {
            throw new GmSSLException("Null input data");
        }
        if (a.length != b.length) {
            throw new GmSSLException("Input length mismatch");
        }

        byte[] out = new byte[a.length];
        xor(a, 0, b, 0, out, 0, a.length);
        return out;
    }

    /**
     * xor two byte array ranges and write the result to output.
     *
     * @param a the first byte array
     * @param aOff the start offset in the first byte array
     * @param b the second byte array
     * @param bOff the start offset in the second byte array
     * @param out the output byte array
     * @param outOff the start offset in the output byte array
     * @param length the number of bytes to xor
     * @throws GmSSLException if any byte range is invalid
     */
    public static void xor(byte[] a, int aOff, byte[] b, int bOff,
                           byte[] out, int outOff, int length) {
        checkRange(a, aOff, length);
        checkRange(b, bOff, length);
        checkRange(out, outOff, length);

        for (int i = 0; i < length; i++) {
            out[outOff + i] = (byte) (a[aOff + i] ^ b[bOff + i]);
        }
    }

    /**
     * xor two byte array blocks and write the result to output.
     *
     * @param a the first byte array
     * @param aOff the start offset in the first byte array
     * @param b the second byte array
     * @param bOff the start offset in the second byte array
     * @param out the output byte array
     * @param outOff the start offset in the output byte array
     * @param blockSize the block size
     * @throws GmSSLException if any byte range is invalid
     */
    public static void xorBlock(byte[] a, int aOff, byte[] b, int bOff,
                                byte[] out, int outOff, int blockSize) {
        xor(a, aOff, b, bOff, out, outOff, blockSize);
    }

    /**
     * xor input byte range into output byte range.
     *
     * @param out the output byte array
     * @param outOff the start offset in the output byte array
     * @param in the input byte array
     * @param inOff the start offset in the input byte array
     * @param length the number of bytes to xor
     * @throws GmSSLException if any byte range is invalid
     */
    public static void xorInPlace(byte[] out, int outOff, byte[] in, int inOff, int length) {
        checkRange(out, outOff, length);
        checkRange(in, inOff, length);

        for (int i = 0; i < length; i++) {
            out[outOff + i] ^= in[inOff + i];
        }
    }

    /**
     * left pad a byte array with zeros to the specified length.
     *
     * @param data the input byte array
     * @param length the output length
     * @return a new byte array of the specified length
     * @throws GmSSLException if data is null, length is negative or input is too long
     */
    public static byte[] leftPad(byte[] data, int length) {
        if (data == null) {
            throw new GmSSLException("Null input data");
        }
        return leftPad(data, 0, data.length, length);
    }

    /**
     * left pad a byte array range with zeros to the specified length.
     *
     * @param data the input byte array
     * @param offset the start offset
     * @param dataLen the number of bytes in the input range
     * @param length the output length
     * @return a new byte array of the specified length
     * @throws GmSSLException if input range is invalid, length is negative or input is too long
     */
    public static byte[] leftPad(byte[] data, int offset, int dataLen, int length) {
        checkRange(data, offset, dataLen);
        checkOutputLength(length);

        if (dataLen > length) {
            throw new GmSSLException("Input data too long");
        }

        byte[] out = new byte[length];
        System.arraycopy(data, offset, out, length - dataLen, dataLen);
        return out;
    }

    /**
     * convert an unsigned big-endian byte array to the specified fixed length.
     *
     * <p>
     * leading zero bytes may be removed if the input is longer than output length.
     * </p>
     *
     * @param data the unsigned big-endian byte array
     * @param length the output length
     * @return a new byte array of the specified length
     * @throws GmSSLException if data is null, length is negative or non-zero data would be truncated
     */
    public static byte[] toFixedLength(byte[] data, int length) {
        if (data == null) {
            throw new GmSSLException("Null input data");
        }
        return toFixedLength(data, 0, data.length, length);
    }

    /**
     * convert an unsigned big-endian byte array range to the specified fixed length.
     *
     * <p>
     * leading zero bytes may be removed if the input is longer than output length.
     * </p>
     *
     * @param data the unsigned big-endian byte array
     * @param offset the start offset
     * @param dataLen the number of bytes in the input range
     * @param length the output length
     * @return a new byte array of the specified length
     * @throws GmSSLException if input range is invalid, length is negative or non-zero data would be truncated
     */
    public static byte[] toFixedLength(byte[] data, int offset, int dataLen, int length) {
        checkRange(data, offset, dataLen);
        checkOutputLength(length);

        int start = firstNonZeroOffset(data, offset, dataLen);
        int normalizedLen = offset + dataLen - start;

        if (normalizedLen > length) {
            throw new GmSSLException("Input data too long");
        }

        byte[] out = new byte[length];
        System.arraycopy(data, start, out, length - normalizedLen, normalizedLen);
        return out;
    }

    /**
     * check whether the byte array contains only zero bytes.
     *
     * @param data the byte array
     * @return true if all bytes are zero
     * @throws GmSSLException if data is null
     */
    public static boolean isAllZero(byte[] data) {
        if (data == null) {
            throw new GmSSLException("Null input data");
        }
        return isAllZero(data, 0, data.length);
    }

    /**
     * check whether the byte array range contains only zero bytes.
     *
     * @param data the byte array
     * @param offset the start offset
     * @param length the number of bytes in the range
     * @return true if all bytes are zero
     * @throws GmSSLException if the byte range is invalid
     */
    public static boolean isAllZero(byte[] data, int offset, int length) {
        checkRange(data, offset, length);

        int diff = 0;
        for (int i = 0; i < length; i++) {
            diff |= data[offset + i];
        }
        return diff == 0;
    }

    /**
     * compare two unsigned big-endian byte arrays.
     *
     * @param a the first unsigned big-endian byte array
     * @param b the second unsigned big-endian byte array
     * @return 0 if equal, negative if a is smaller, positive if a is greater
     * @throws GmSSLException if either input array is null
     */
    public static int compareUnsigned(byte[] a, byte[] b) {
        if (a == null || b == null) {
            throw new GmSSLException("Null input data");
        }
        return compareUnsigned(a, 0, a.length, b, 0, b.length);
    }

    /**
     * compare two unsigned big-endian byte array ranges.
     *
     * @param a the first unsigned big-endian byte array
     * @param aOff the start offset in the first byte array
     * @param aLen the length of the first byte array range
     * @param b the second unsigned big-endian byte array
     * @param bOff the start offset in the second byte array
     * @param bLen the length of the second byte array range
     * @return 0 if equal, negative if a is smaller, positive if a is greater
     * @throws GmSSLException if either byte range is invalid
     */
    public static int compareUnsigned(byte[] a, int aOff, int aLen,
                                      byte[] b, int bOff, int bLen) {
        checkRange(a, aOff, aLen);
        checkRange(b, bOff, bLen);

        int aStart = firstNonZeroOffset(a, aOff, aLen);
        int bStart = firstNonZeroOffset(b, bOff, bLen);
        int aNormalizedLen = aOff + aLen - aStart;
        int bNormalizedLen = bOff + bLen - bStart;

        if (aNormalizedLen != bNormalizedLen) {
            return aNormalizedLen - bNormalizedLen;
        }

        for (int i = 0; i < aNormalizedLen; i++) {
            int av = a[aStart + i] & 0xff;
            int bv = b[bStart + i] & 0xff;

            if (av != bv) {
                return av - bv;
            }
        }

        return 0;
    }

    /**
     * clear the byte array by filling it with zero bytes
     *
     * @param data the byte array to clear, or {@code null}
     */
    public static void clear(byte[] data) {
        if (data != null) {
            Arrays.fill(data, (byte) 0);
        }
    }

    /**
     * clear the int array by filling it with zero bytes
     *
     * @param data the byte array to clear, or {@code null}
     */
    public static void clear(int[] data) {
        if (data != null) {
            Arrays.fill(data, 0);
        }
    }

    /**
     * clear the long array by filling it with zero bytes
     *
     * @param data the byte array to clear, or {@code null}
     */
    public static void clear(long[] data) {
        if (data != null) {
            Arrays.fill(data, 0L);
        }
    }

    private static void checkOutputLength(int length) {
        if (length < 0) {
            throw new GmSSLException("Invalid output length");
        }
    }

    private static int firstNonZeroOffset(byte[] data, int offset, int length) {
        int end = offset + length;
        int i = offset;

        while (i < end && data[i] == 0) {
            i++;
        }

        return i;
    }
}
