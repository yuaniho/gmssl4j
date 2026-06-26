package org.yuaniho.sm3;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.kdf.X963Kdf;

import static org.yuaniho.sm3.Sm3DigestMeta.*;

/**
 * SM3 key derivation function.
 */
public final class Sm3Kdf {
    private Sm3Kdf() {
    }

    public static byte[] derive(byte[] z, int length) {
        if (z == null) {
            throw new GmSSLException("Invalid SM3 KDF input");
        }

        byte[] output = new byte[checkedLength(length)];
        derive(z, 0, z.length, output, 0, length);
        return output;
    }

    public static int derive(byte[] z, int zOffset, int zLength,
                             byte[] output, int outputOffset, int length) {
        Bytes.checkRange(z, zOffset, zLength);
        Bytes.checkRange(output, outputOffset, checkedLength(length));

        return X963Kdf.derive(SM3_META, z, zOffset, zLength,
                null, 0, 0, output, outputOffset, length);
    }

    private static int checkedLength(int length) {
        if (length <= 0) {
            throw new GmSSLException("Invalid SM3 KDF output length");
        }
        return length;
    }
}
