package org.yuaniho.crypto.cipher;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;

/**
 * GF(2^128) utility class
 */
public final class Gf128 {
    public static final int BLOCK_SIZE = 16;
    private static final int FIELD_BITS = 128;
    private static final int REDUCTION = 0xe1;

    private Gf128() {
    }

    /**
     * add two GF(2^128) elements
     *
     * @param a the first GF(2^128) element
     * @param b the second GF(2^128) element
     * @return {@code a + b}
     */
    public static byte[] add(byte[] a, byte[] b) {
        checkElement(a);
        checkElement(b);
        byte[] out = new byte[BLOCK_SIZE];
        add(a, 0, b, 0, out, 0);
        return out;
    }

    /**
     * add two GF(2^128) element ranges and write the result to output
     *
     * @param a the first byte array
     * @param aOff the start offset in the first byte array
     * @param b the second byte array
     * @param bOff the start offset in the second byte array
     * @param out the output byte array
     * @param outOff the start offset in the output byte array
     */
    public static void add(byte[] a, int aOff, byte[] b, int bOff, byte[] out, int outOff) {
        Bytes.xor(a, aOff, b, bOff, out, outOff, BLOCK_SIZE);
    }

    /**
     * multiply two GF(2^128) elements
     *
     * @param a the first GF(2^128) element
     * @param b the second GF(2^128) element
     * @return {@code a * b}
     */
    public static byte[] multiply(byte[] a, byte[] b) {
        checkElement(a);
        checkElement(b);
        byte[] out = new byte[BLOCK_SIZE];
        multiply(a, 0, b, 0, out, 0);
        return out;
    }

    /**
     * multiply two GF(2^128) element ranges and write the result to output
     *
     * @param a the first byte array
     * @param aOff the start offset in the first byte array
     * @param b the second byte array
     * @param bOff the start offset in the second byte array
     * @param out the output byte array
     * @param outOff the start offset in the output byte array
     */
    public static void multiply(byte[] a, int aOff, byte[] b, int bOff, byte[] out, int outOff) {
        Bytes.checkRange(a, aOff, BLOCK_SIZE);
        Bytes.checkRange(b, bOff, BLOCK_SIZE);
        Bytes.checkRange(out, outOff, BLOCK_SIZE);

        byte[] z = new byte[BLOCK_SIZE];
        byte[] v = Bytes.copyOfRange(b, bOff, BLOCK_SIZE);

        try {
            for (int i = 0; i < FIELD_BITS; i++) {
                if ((a[aOff + (i >>> 3)] & (1 << (7 - (i & 7)))) != 0) {
                    xor(z, v);
                }

                multiplyByXInPlace(v);
            }

            System.arraycopy(z, 0, out, outOff, BLOCK_SIZE);
        } finally {
            Bytes.clear(z);
            Bytes.clear(v);
        }
    }

    /**
     * create a reusable multiplier for a fixed GF(2^128) element
     *
     * @param multiplier the multiplier
     * @return a precomputed multiplier
     */
    static Gf128Multiplier multiplier(byte[] multiplier) {
        checkElement(multiplier);
        return new Gf128Multiplier(multiplier, 0);
    }

    /**
     * multiply a GF(2^128) element in place
     *
     * @param value the value to update
     * @param multiplier the multiplier
     */
    public static void multiplyInPlace(byte[] value, byte[] multiplier) {
        checkElement(value);
        checkElement(multiplier);
        byte[] out = multiply(value, multiplier);
        try {
            System.arraycopy(out, 0, value, 0, BLOCK_SIZE);
        } finally {
            Bytes.clear(out);
        }
    }

    /**
     * multiply a GF(2^128) element by x
     *
     * @param value the GF(2^128) element
     * @return {@code value * x}
     */
    public static byte[] multiplyByX(byte[] value) {
        checkElement(value);
        byte[] out = Bytes.copy(value);
        multiplyByXInPlace(out);
        return out;
    }

    /**
     * multiply a GF(2^128) element by x in place
     *
     * @param value the value to update
     */
    public static void multiplyByXInPlace(byte[] value) {
        checkElement(value);

        boolean lsb = (value[BLOCK_SIZE - 1] & 1) != 0;
        shiftRightOne(value);
        if (lsb) {
            value[0] ^= (byte) REDUCTION;
        }
    }

    private static void shiftRightOne(byte[] value) {
        int carry = 0;
        for (int i = 0; i < BLOCK_SIZE; i++) {
            int current = value[i] & 0xff;
            value[i] = (byte) ((current >>> 1) | carry);
            carry = (current & 1) << 7;
        }
    }

    private static void xor(byte[] a, byte[] b) {
        for (int i = 0; i < BLOCK_SIZE; i++) {
            a[i] ^= b[i];
        }
    }

    static void checkElement(byte[] value) {
        if (value == null || value.length != BLOCK_SIZE) {
            throw new GmSSLException("Invalid GF(2^128) element");
        }
    }
}
