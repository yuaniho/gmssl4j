package org.yuaniho.core;

import java.security.SecureRandom;

/**
 * GmSSL secure randoms util
 */
public final class SecureRandoms {
    private static final SecureRandom DEFAULT = new SecureRandom();

    private SecureRandoms() {}

    public static SecureRandom getDefault() {
        return DEFAULT;
    }

    /**
     * generates a secure random byte array of specified length
     *
     * @param len specified length
     * @return secure random byte array
     * @throws GmSSLException if the length less then 0
     */
    public static byte[] randomBytes(int len) {
        if (len < 0) {
            throw new GmSSLException("Invalid random length");
        }
        byte[] out = new byte[len];
        DEFAULT.nextBytes(out);
        return out;
    }

    /**
     * fills the given byte array with secure random bytes
     *
     * @param out the output buffer to be filled with random bytes
     * @throws GmSSLException if the output buffer is null
     */
    public static void randomBytes(byte[] out) {
        if (out == null) {
            throw new GmSSLException("Null output buffer");
        }
        DEFAULT.nextBytes(out);
    }

    /**
     * fills the specified range of the output buffer with secure random bytes.
     *
     * @param out the output buffer
     * @param offset the start offset in the output buffer
     * @param length the number of random bytes to generate
     * @throws GmSSLException if the output range is invalid
     */
    public static void randomBytes(byte[] out, int offset, int length) {
        Bytes.checkRange(out, offset, length);
        byte[] tmp = new byte[length];
        DEFAULT.nextBytes(tmp);
        System.arraycopy(tmp, 0, out, offset, length);
        Bytes.clear(tmp);
    }
}
