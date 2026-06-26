package org.yuaniho.crypto.hmac;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.ConstantTime;
import org.yuaniho.crypto.digest.DigestMeta;

/**
 * HMAC utility class
 */
public final class HmacUtil {
    private HmacUtil() {
    }

    /**
     * compute HMAC with specified digest metadata
     *
     * @param digestMeta the digest metadata
     * @param key the HMAC key
     * @param data the input data
     * @return the MAC value
     */
    public static byte[] hmac(DigestMeta digestMeta, byte[] key, byte[] data) {
        Hmac hmac = new Hmac(digestMeta, key);
        hmac.update(data);
        return hmac.doFinal();
    }

    /**
     * compute HMAC with specified digest algorithm
     *
     * @param digestAlgorithm the digest algorithm name
     * @param key the HMAC key
     * @param data the input data
     * @return the MAC value
     */
    public static byte[] hmac(String digestAlgorithm, byte[] key, byte[] data) {
        Hmac hmac = new Hmac(digestAlgorithm, key);
        hmac.update(data);
        return hmac.doFinal();
    }

    /**
     * verify HMAC with specified digest metadata
     *
     * @param digestMeta the digest metadata
     * @param key the HMAC key
     * @param data the input data
     * @param expected the expected MAC value
     * @return true if the MAC value is valid
     */
    public static boolean verify(DigestMeta digestMeta, byte[] key, byte[] data, byte[] expected) {
        byte[] actual = hmac(digestMeta, key, data);
        try {
            return ConstantTime.equals(actual, expected);
        } finally {
            Bytes.clear(actual);
        }
    }

    /**
     * verify HMAC with specified digest algorithm
     *
     * @param digestAlgorithm the digest algorithm name
     * @param key the HMAC key
     * @param data the input data
     * @param expected the expected MAC value
     * @return true if the MAC value is valid
     */
    public static boolean verify(String digestAlgorithm, byte[] key, byte[] data, byte[] expected) {
        byte[] actual = hmac(digestAlgorithm, key, data);
        try {
            return ConstantTime.equals(actual, expected);
        } finally {
            Bytes.clear(actual);
        }
    }
}
