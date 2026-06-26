package org.yuaniho.sm3;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.kdf.Pbkdf2Hmac;

import static org.yuaniho.sm3.Sm3DigestMeta.*;

/**
 * PBKDF2-HMAC-SM3 implementation.
 */
public final class Sm3Pbkdf2 {
    public static final int MIN_ITERATIONS = 10000;
    public static final int MAX_ITERATIONS = 0x00ffffff;
    public static final int MAX_SALT_SIZE = 64;
    public static final int DEFAULT_SALT_SIZE = 8;

    private Sm3Pbkdf2() {
    }

    public static byte[] derive(byte[] password, byte[] salt, int iterations, int length) {
        byte[] output = new byte[checkedLength(length)];
        derive(password, salt, iterations, output, 0, length);
        return output;
    }

    public static int derive(byte[] password, byte[] salt, int iterations,
                             byte[] output, int outputOffset, int length) {
        checkInput(password, salt, iterations, length);
        return Pbkdf2Hmac.derive(SM3_META, password, salt,
                iterations, output, outputOffset, length);
    }

    private static void checkInput(byte[] password, byte[] salt, int iterations, int length) {
        if (password == null) {
            throw new GmSSLException("Invalid SM3 PBKDF2 password");
        }
        if (salt == null || salt.length == 0 || salt.length > MAX_SALT_SIZE) {
            throw new GmSSLException("Invalid SM3 PBKDF2 salt");
        }
        if (iterations <= 0 || iterations > MAX_ITERATIONS) {
            throw new GmSSLException("Invalid SM3 PBKDF2 iteration count");
        }
        checkedLength(length);
    }

    private static int checkedLength(int length) {
        if (length <= 0) {
            throw new GmSSLException("Invalid SM3 PBKDF2 output length");
        }
        return length;
    }
}
