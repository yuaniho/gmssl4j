package org.yuaniho.core;

/**
 * constant-time compare util
 */
public final class ConstantTime {
    private ConstantTime() {}

    /**
     * compare tow byte arrays, length and contents
     *
     * @param a the first byte array
     * @param b the second byte array
     * @return {@code true} if both arrays have the same length and contents
     */
    public static boolean equals(byte[] a, byte[] b) {
        if (a == null || b == null) {
            return false;
        }

        int diff = a.length ^ b.length;
        int len = Math.min(a.length, b.length);

        for (int i = 0; i < len; i++) {
            diff |= a[i] ^ b[i];
        }

        return diff == 0;
    }

    /**
     * compare whether the contents within the specified range of two byte arrays are consistent
     *
     * @param a the first byte array
     * @param aOff the start offset in the first array
     * @param b the second byte array
     * @param bOff the start offset in the second array
     * @param len the number of bytes to compare
     * @return {@code true} if the two ranges contain the same bytes
     * @throws GmSSLException if either byte range is invalid
     */
    public static boolean equals(byte[] a, int aOff, byte[] b, int bOff, int len) {
        Bytes.checkRange(a, aOff, len);
        Bytes.checkRange(b, bOff, len);

        int diff = 0;
        for (int i = 0; i < len; i++) {
            diff |= a[aOff + i] ^ b[bOff + i];
        }
        return diff == 0;
    }

    /**
     * test whether an integer is zero
     *
     * @param x the value to test
     * @return {@code 1} if {@code x == 0}, otherwise {@code 0}
     */
    public static int isZero(int x) {
        return ((x | -x) >>> 31) ^ 1;
    }

    /**
     * test whether an integer is non-zero.
     *
     * @param x the value to test
     * @return {@code 1} if {@code x != 0}, otherwise {@code 0}
     */
    public static int isNonZero(int x) {
        return (x | -x) >>> 31;
    }

    /**
     * select one of two values using a 0/1 mask.
     * <p>
     * {@code select(1, a, b)} returns {@code a}
     * <p>
     * {@code select(0, a, b)} returns {@code b}
     *
     * @param mask the selection mask, must be {@code 0} or {@code 1}
     * @param a the value selected when {@code mask == 1}
     * @param b the value selected when {@code mask == 0}
     * @return {@code a} if {@code mask == 1}, otherwise {@code b}
     */
    public static int select(int mask, int a, int b) {
        mask = -mask;
        return (a & mask) | (b & ~mask);
    }
}
