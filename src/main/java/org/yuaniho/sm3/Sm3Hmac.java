package org.yuaniho.sm3;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.ConstantTime;
import org.yuaniho.crypto.hmac.Hmac;
import static org.yuaniho.sm3.Sm3DigestMeta.*;

/**
 * HMAC-SM3 implementation.
 */
public final class Sm3Hmac {
    public static final int MAC_SIZE = Sm3Digest.DIGEST_SIZE;
    public static final int BLOCK_SIZE = Sm3Digest.BLOCK_SIZE;

    private final Hmac hmac;

    public Sm3Hmac(byte[] key) {
        hmac = new Hmac(SM3_META, key);
    }

    public void update(byte[] input) {
        update(input, 0, input.length);
    }

    public void update(byte[] input, int offset, int length) {
        hmac.update(input, offset, length);
    }

    public byte[] doFinal() {
        return hmac.doFinal();
    }

    public int doFinal(byte[] output, int offset) {
        return hmac.doFinal(output, offset);
    }

    public boolean verify(byte[] input, byte[] expected) {
        byte[] actual = null;
        try {
            update(input);
            actual = doFinal();
            return ConstantTime.equals(actual, expected);
        } finally {
            Bytes.clear(actual);
        }
    }

    public void reset() {
        hmac.reset();
    }
}
