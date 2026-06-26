package org.yuaniho.crypto.digest;

import org.yuaniho.core.ObjectIdentifier;

import java.util.function.Supplier;

import static org.yuaniho.crypto.digest.DigestMetas.*;

/**
 * digest algorithm utility class
 */
public final class Digests {
    private static final DigestRepository repo = new DigestRepository();

    static {
        repo.register(SHA1_META, () -> new JdkDigest(SHA1_META));
        repo.register(SHA224_META, () -> new JdkDigest(SHA224_META));
        repo.register(SHA256_META, () -> new JdkDigest(SHA256_META));
        repo.register(SHA384_META, () -> new JdkDigest(SHA384_META));
        repo.register(SHA512_META, () -> new JdkDigest(SHA512_META));
        repo.register(SHA512_224_META, () -> new JdkDigest(SHA512_224_META));
        repo.register(SHA512_256_META, () -> new JdkDigest(SHA512_256_META));
    }

    private Digests() {
    }

    public static void register(DigestMeta meta, Supplier<Digest> supplier) {
        repo.register(meta, supplier);
    }

    /**
     * get a new digest object by object identifier
     *
     * @param oid the digest algorithm object identifier
     * @return a new digest object
     */
    public static Digest getDigester(ObjectIdentifier oid) {
        return repo.getDigester(oid);
    }

    /**
     * get a new digest object by metadata
     *
     * @param meta the digest metadata
     * @return a new digest object
     */
    public static Digest getDigester(DigestMeta meta) {
        return repo.getDigester(meta);
    }

    /**
     * get a new digest object by algorithm name
     *
     * @param algorithm the digest algorithm name
     * @return a new digest object
     */
    public static Digest getDigester(String algorithm) {
        return repo.getDigester(algorithm);
    }

    /**
     * digest input data with specified algorithm
     *
     * @param algorithm the digest algorithm name
     * @param data the input data
     * @return the digest value
     */
    public static byte[] digest(String algorithm, byte[] data) {
        Digest digest = getDigester(algorithm);
        digest.update(data);
        return digest.doFinal();
    }
}
