package org.yuaniho.crypto.kdf;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.digest.DigestMeta;
import org.yuaniho.crypto.digest.Digests;
import org.yuaniho.crypto.hmac.Hmac;
import org.yuaniho.crypto.hmac.HmacUtil;

/**
 * HKDF key derivation function
 */
public final class Hkdf {
    private Hkdf() {
    }

    /**
     * extract pseudorandom key with specified digest metadata
     *
     * @param digestMeta the digest metadata
     * @param salt the optional salt
     * @param ikm the input key material
     * @return the pseudorandom key
     * @throws GmSSLException if digest metadata or input key material is invalid
     */
    public static byte[] extract(DigestMeta digestMeta, byte[] salt, byte[] ikm) {
        checkDigestMeta(digestMeta);
        if (ikm == null) {
            throw new GmSSLException("Invalid HKDF input key material");
        }

        byte[] actualSalt = salt == null ? new byte[digestMeta.digestSize()] : salt;
        return HmacUtil.hmac(digestMeta, actualSalt, ikm);
    }

    /**
     * extract pseudorandom key with specified digest algorithm
     *
     * @param digestAlgorithm the digest algorithm name
     * @param salt the optional salt
     * @param ikm the input key material
     * @return the pseudorandom key
     * @throws GmSSLException if digest algorithm or input key material is invalid
     */
    public static byte[] extract(String digestAlgorithm, byte[] salt, byte[] ikm) {
        return extract(Digests.getDigester(digestAlgorithm).meta(), salt, ikm);
    }

    /**
     * expand pseudorandom key with specified digest metadata
     *
     * @param digestMeta the digest metadata
     * @param prk the pseudorandom key
     * @param info the optional context information
     * @param length the output key material length in bytes
     * @return the output key material
     * @throws GmSSLException if input parameter is invalid
     */
    public static byte[] expand(DigestMeta digestMeta, byte[] prk, byte[] info, int length) {
        checkDigestMeta(digestMeta);
        if (prk == null) {
            throw new GmSSLException("Invalid HKDF pseudorandom key");
        }
        checkLength(digestMeta, length);

        byte[] output = new byte[length];
        byte[] t = new byte[digestMeta.digestSize()];
        byte[] counter = new byte[1];
        Hmac hmac = new Hmac(digestMeta, prk);
        int offset = 0;
        int tLength = 0;

        try {
            for (int i = 1; offset < length; i++) {
                if (tLength > 0) {
                    hmac.update(t, 0, tLength);
                }
                if (info != null && info.length > 0) {
                    hmac.update(info);
                }

                counter[0] = (byte) i;
                hmac.update(counter);

                hmac.doFinal(t, 0);
                tLength = t.length;

                int copyLen = Math.min(tLength, length - offset);
                System.arraycopy(t, 0, output, offset, copyLen);
                offset += copyLen;
            }

            return output;
        } finally {
            Bytes.clear(t);
            Bytes.clear(counter);
        }
    }

    /**
     * expand pseudorandom key with specified digest algorithm
     *
     * @param digestAlgorithm the digest algorithm name
     * @param prk the pseudorandom key
     * @param info the optional context information
     * @param length the output key material length in bytes
     * @return the output key material
     * @throws GmSSLException if input parameter is invalid
     */
    public static byte[] expand(String digestAlgorithm, byte[] prk, byte[] info, int length) {
        return expand(Digests.getDigester(digestAlgorithm).meta(), prk, info, length);
    }

    /**
     * derive output key material with specified digest metadata
     *
     * @param digestMeta the digest metadata
     * @param ikm the input key material
     * @param salt the optional salt
     * @param info the optional context information
     * @param length the output key material length in bytes
     * @return the output key material
     * @throws GmSSLException if input parameter is invalid
     */
    public static byte[] derive(DigestMeta digestMeta, byte[] ikm, byte[] salt, byte[] info, int length) {
        byte[] prk = extract(digestMeta, salt, ikm);
        try {
            return expand(digestMeta, prk, info, length);
        } finally {
            Bytes.clear(prk);
        }
    }

    /**
     * derive output key material with specified digest algorithm
     *
     * @param digestAlgorithm the digest algorithm name
     * @param ikm the input key material
     * @param salt the optional salt
     * @param info the optional context information
     * @param length the output key material length in bytes
     * @return the output key material
     * @throws GmSSLException if input parameter is invalid
     */
    public static byte[] derive(String digestAlgorithm, byte[] ikm, byte[] salt, byte[] info, int length) {
        return derive(Digests.getDigester(digestAlgorithm).meta(), ikm, salt, info, length);
    }

    private static void checkDigestMeta(DigestMeta digestMeta) {
        if (digestMeta == null || digestMeta.digestSize() <= 0) {
            throw new GmSSLException("Invalid HKDF digest metadata");
        }
    }

    private static void checkLength(DigestMeta digestMeta, int length) {
        long maxLen = (long) digestMeta.digestSize() * 255;
        if (length <= 0 || length > maxLen) {
            throw new GmSSLException("Invalid HKDF output length");
        }
    }
}
