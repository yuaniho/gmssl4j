package org.yuaniho.crypto.digest;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;

import java.security.DigestException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * JDK message digest adapter
 */
final class JdkDigest implements Digest {
    private final DigestMeta meta;
    private final String algorithm;
    private final MessageDigest digest;

    /**
     * create a JDK digest adapter
     *
     * @param meta the digest metadata
     * @throws GmSSLException if metadata or JDK digest algorithm is invalid
     */
    JdkDigest(DigestMeta meta) {
        this(meta, getMessageDigest(meta));
    }

    private JdkDigest(DigestMeta meta, MessageDigest digest) {
        if (meta == null || meta.algorithm() == null || digest == null) {
            throw new GmSSLException("Invalid digest algorithm metadata");
        }

        int digestSize = digest.getDigestLength();
        if (digestSize > 0 && digestSize != meta.digestSize()) {
            throw new GmSSLException("Invalid JDK digest output size");
        }

        this.meta = meta;
        this.algorithm = meta.algorithm();
        this.digest = digest;
    }

    @Override
    public DigestMeta meta() {
        return meta;
    }

    @Override
    public void update(byte[] input, int offset, int length) {
        Bytes.checkRange(input, offset, length);
        digest.update(input, offset, length);
    }

    @Override
    public int doFinal(byte[] output, int offset) {
        Bytes.checkRange(output, offset, meta.digestSize());

        try {
            return digest.digest(output, offset, meta.digestSize());
        } catch (DigestException e) {
            throw new GmSSLException("Invalid digest output buffer", e);
        }
    }

    @Override
    public void reset() {
        digest.reset();
    }

    @Override
    public Digest copy() {
        try {
            return new JdkDigest(meta, (MessageDigest) digest.clone());
        } catch (CloneNotSupportedException e) {
            throw new GmSSLException("Unsupported digest state copy: " + algorithm, e);
        }
    }

    private static MessageDigest getMessageDigest(DigestMeta meta) {
        if (meta == null || meta.algorithm() == null || meta.algorithm().isEmpty()) {
            throw new GmSSLException("Invalid digest algorithm metadata");
        }

        try {
            return MessageDigest.getInstance(meta.algorithm());
        } catch (NoSuchAlgorithmException e) {
            throw new GmSSLException("Unsupported JDK digest algorithm: " + meta.algorithm(), e);
        }
    }
}
