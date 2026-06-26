package org.yuaniho.sm9.base;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.sm3.Sm3Digest;
import org.yuaniho.sm9.math.Fn;

public final class Sm9Hash {
    public static final byte HID_SIGN = 0x01;
    public static final byte HID_EXCH = 0x02;
    public static final byte HID_ENC = 0x03;

    private static final byte HASH1_PREFIX = 0x01;
    public static final byte HASH2_PREFIX = 0x02;
    private static final byte[] CT1 = {0, 0, 0, 1};
    private static final byte[] CT2 = {0, 0, 0, 2};
    private static final int HASH_TO_RANGE_SIZE = 40;

    private Sm9Hash() {}

    public static Fn h1(byte[] id) {
        return h1(id, HID_SIGN);
    }

    public static Fn h1(byte[] id, byte hid) {
        if (id == null) {
            throw new GmSSLException("Null SM9 identity");
        }
        return hashToRange(HASH1_PREFIX, id, hid);
    }

    public static Fn h2(byte[] message, byte[] w) {
        if (message == null || w == null) {
            throw new GmSSLException("Null SM9 H2 input");
        }
        Sm3Digest digest = h2Digest();
        digest.update(message);
        return h2(digest, w);
    }

    public static Sm3Digest h2Digest() {
        Sm3Digest digest = new Sm3Digest();
        digest.update(HASH2_PREFIX);
        return digest;
    }

    public static Fn h2(Sm3Digest digest, byte[] w) {
        if (digest == null || w == null) {
            throw new GmSSLException("Null SM9 H2 input");
        }
        return hashToRange(digest, w);
    }

    private static Fn hashToRange(byte prefix, byte[] data, byte suffix) {
        byte[] hash = new byte[HASH_TO_RANGE_SIZE];
        byte[] hash2 = new byte[Sm3Digest.DIGEST_SIZE];
        digest(prefix, data, suffix, CT1, hash, 0);
        digest(prefix, data, suffix, CT2, hash2, 0);
        System.arraycopy(hash2, 0, hash, Sm3Digest.DIGEST_SIZE, HASH_TO_RANGE_SIZE - Sm3Digest.DIGEST_SIZE);
        return Fn.fromHash(hash);
    }

    private static Fn hashToRange(Sm3Digest digest, byte[] suffix) {
        byte[] hash = new byte[HASH_TO_RANGE_SIZE];
        byte[] hash2 = new byte[Sm3Digest.DIGEST_SIZE];
        Sm3Digest digest1 = (Sm3Digest) digest.copy();
        Sm3Digest digest2 = (Sm3Digest) digest.copy();

        digest1.update(suffix);
        digest1.update(CT1);
        digest1.doFinal(hash, 0);

        digest2.update(suffix);
        digest2.update(CT2);
        digest2.doFinal(hash2, 0);

        System.arraycopy(hash2, 0, hash, Sm3Digest.DIGEST_SIZE, HASH_TO_RANGE_SIZE - Sm3Digest.DIGEST_SIZE);
        return Fn.fromHash(hash);
    }

    private static void digest(
            byte prefix,
            byte[] data,
            byte suffix,
            byte[] counter,
            byte[] output,
            int offset) {
        Sm3Digest digest = new Sm3Digest();
        digest.update(prefix);
        digest.update(data);
        digest.update(suffix);
        digest.update(counter);
        digest.doFinal(output, offset);
    }
}
