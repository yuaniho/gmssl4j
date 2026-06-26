package org.yuaniho.crypto.digest;

import org.yuaniho.core.ObjectIdentifier;

/**
 * digest algorithm metadata class
 *
 */
public record DigestMeta(
        String algorithm,
        int digestSize,
        int blockSize,
        ObjectIdentifier oid
) {
    /**
     * create a digest metadata object
     *
     * @param algorithm the digest algorithm name
     * @param digestSize the digest output size in bytes
     * @param blockSize the digest block size in bytes
     * @param oid the digest algorithm object identifier
     * @return a digest metadata object
     */
    public static DigestMeta of(
            String algorithm,
            int digestSize,
            int blockSize,
            ObjectIdentifier oid) {
        return new DigestMeta(algorithm,digestSize, blockSize, oid);
    }
}
