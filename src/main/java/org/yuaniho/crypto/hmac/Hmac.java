package org.yuaniho.crypto.hmac;

import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.digest.Digest;
import org.yuaniho.crypto.digest.DigestMeta;
import org.yuaniho.crypto.digest.Digests;

/**
 * HMAC implementation based on digest algorithm
 */
public final class Hmac {
    private static final byte IPAD = 0x36;
    private static final byte OPAD = 0x5c;

    private final DigestMeta digestMeta;
    private final Digest innerBase;
    private final Digest outerBase;
    private final byte[] innerHash;
    private Digest digest;
    private Digest outerDigest;

    /**
     * create a HMAC context
     *
     * @param digestMeta the digest metadata
     * @param key the HMAC key
     * @throws GmSSLException if digest metadata or key is invalid
     */
    public Hmac(DigestMeta digestMeta, byte[] key) {
        if (digestMeta == null || digestMeta.blockSize() <= 0 || digestMeta.digestSize() <= 0) {
            throw new GmSSLException("Invalid HMAC digest metadata");
        }
        if (key == null) {
            throw new GmSSLException("Invalid HMAC key");
        }

        this.digestMeta = digestMeta;
        this.innerHash = new byte[digestMeta.digestSize()];

        int blockSize = digestMeta.blockSize();
        byte[] keyBlock = new byte[blockSize];
        byte[] normalizedKey = null;
        byte[] ipad = new byte[blockSize];
        byte[] opad = new byte[blockSize];

        try {
            if (key.length > blockSize) {
                Digest keyDigest = Digests.getDigester(digestMeta);
                keyDigest.update(key);
                normalizedKey = new byte[digestMeta.digestSize()];
                keyDigest.doFinal(normalizedKey, 0);
                System.arraycopy(normalizedKey, 0, keyBlock, 0, normalizedKey.length);
            } else {
                System.arraycopy(key, 0, keyBlock, 0, key.length);
            }

            for (int i = 0; i < blockSize; i++) {
                ipad[i] = (byte) (keyBlock[i] ^ IPAD);
                opad[i] = (byte) (keyBlock[i] ^ OPAD);
            }

            Digest inner = Digests.getDigester(digestMeta);
            inner.update(ipad);
            this.innerBase = inner.copy();

            Digest outer = Digests.getDigester(digestMeta);
            outer.update(opad);
            this.outerBase = outer.copy();

            reset();
        } finally {
            Bytes.clear(keyBlock);
            Bytes.clear(normalizedKey);
            Bytes.clear(ipad);
            Bytes.clear(opad);
        }
    }

    /**
     * create a HMAC context
     *
     * @param digestAlgorithm the digest algorithm name
     * @param key the HMAC key
     * @throws GmSSLException if digest algorithm or key is invalid
     */
    public Hmac(String digestAlgorithm, byte[] key) {
        this(Digests.getDigester(digestAlgorithm).meta(), key);
    }

    /**
     * get digest metadata used by this HMAC
     *
     * @return the digest metadata
     */
    public DigestMeta digestMeta() {
        return digestMeta;
    }

    /**
     * get HMAC output size
     *
     * @return the HMAC output size in bytes
     */
    public int macSize() {
        return digestMeta.digestSize();
    }

    /**
     * update this HMAC with input byte array range
     *
     * @param input the input byte array
     * @param offset the start offset
     * @param length the number of bytes to update
     */
    public void update(byte[] input, int offset, int length) {
        digest.update(input, offset, length);
    }

    /**
     * update this HMAC with input byte array
     *
     * @param input the input byte array
     */
    public void update(byte[] input) {
        update(input, 0, input.length);
    }

    /**
     * update this HMAC with input byte slice
     *
     * @param input the input byte slice
     */
    public void update(ByteSlice input) {
        update(input.data(), input.offset(), input.length());
    }

    /**
     * finish this HMAC and return the MAC value
     *
     * @return the MAC value
     */
    public byte[] doFinal() {
        byte[] output = new byte[macSize()];
        doFinal(output, 0);
        return output;
    }

    /**
     * finish this HMAC and write the MAC value into output byte array
     *
     * @param output the output byte array
     * @param offset the start offset in the output byte array
     * @return the number of bytes written
     */
    public int doFinal(byte[] output, int offset) {
        Bytes.checkRange(output, offset, macSize());

        try {
            digest.doFinal(innerHash, 0);
            outerDigest = resetDigest(outerDigest, outerBase);
            outerDigest.update(innerHash);
            return outerDigest.doFinal(output, offset);
        } finally {
            Bytes.clear(innerHash);
            reset();
        }
    }

    /**
     * reset this HMAC state
     */
    public void reset() {
        digest = resetDigest(digest, innerBase);
    }

    private static Digest resetDigest(Digest digest, Digest base) {
        if (digest != null && digest.canCopyStateFrom(base)) {
            digest.copyStateFrom(base);
            return digest;
        }

        return base.copy();
    }
}
