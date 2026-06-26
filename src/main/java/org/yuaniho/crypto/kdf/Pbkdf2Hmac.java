package org.yuaniho.crypto.kdf;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.Endian;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.digest.DigestMeta;
import org.yuaniho.crypto.hmac.Hmac;

/**
 * PBKDF2 implementation based on the project's HMAC abstraction.
 */
public final class Pbkdf2Hmac {
    private Pbkdf2Hmac() {
    }

    public static byte[] derive(DigestMeta digestMeta, byte[] password, byte[] salt,
                                int iterationCount, int keyLength) {
        byte[] output = new byte[checkedKeyLength(digestMeta, keyLength)];
        derive(digestMeta, password, salt, iterationCount, output, 0, keyLength);
        return output;
    }

    public static int derive(DigestMeta digestMeta, byte[] password, byte[] salt,
                             int iterationCount,
                             byte[] output, int outputOffset, int keyLength) {
        checkInput(digestMeta, password, salt, iterationCount, keyLength);
        Bytes.checkRange(output, outputOffset, keyLength);

        Hmac hmac = new Hmac(digestMeta, password);
        byte[] iter = new byte[4];
        byte[] u = new byte[digestMeta.digestSize()];
        byte[] t = new byte[digestMeta.digestSize()];
        int written = 0;
        int blockIndex = 1;

        try {
            while (written < keyLength) {
                Endian.putUint32BE(iter, 0, blockIndex++);

                hmac.update(salt);
                hmac.update(iter);
                hmac.doFinal(u, 0);
                System.arraycopy(u, 0, t, 0, t.length);

                for (int i = 1; i < iterationCount; i++) {
                    hmac.update(u);
                    hmac.doFinal(u, 0);
                    Bytes.xorInPlace(t, 0, u, 0, t.length);
                }

                int copyLen = Math.min(t.length, keyLength - written);
                System.arraycopy(t, 0, output, outputOffset + written, copyLen);
                written += copyLen;
            }

            return written;
        } finally {
            Bytes.clear(iter);
            Bytes.clear(u);
            Bytes.clear(t);
        }
    }

    private static void checkInput(DigestMeta digestMeta, byte[] password, byte[] salt,
                                   int iterationCount, int keyLength) {
        checkedKeyLength(digestMeta, keyLength);
        if (password == null) {
            throw new GmSSLException("Invalid PBKDF2 password");
        }
        if (salt == null || salt.length == 0) {
            throw new GmSSLException("Invalid PBKDF2 salt");
        }
        if (iterationCount <= 0) {
            throw new GmSSLException("Invalid PBKDF2 iteration count");
        }
    }

    private static int checkedKeyLength(DigestMeta digestMeta, int keyLength) {
        if (digestMeta == null || digestMeta.digestSize() <= 0 || digestMeta.blockSize() <= 0) {
            throw new GmSSLException("Invalid PBKDF2 digest metadata");
        }
        if (keyLength <= 0) {
            throw new GmSSLException("Invalid PBKDF2 key length");
        }

        long blocks = ((long) keyLength + digestMeta.digestSize() - 1) / digestMeta.digestSize();
        if (blocks > 0xffffffffL) {
            throw new GmSSLException("PBKDF2 key length too large");
        }

        return keyLength;
    }
}
