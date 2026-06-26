package org.yuaniho.crypto.digest;

import static org.yuaniho.tag.AlgorithmTag.*;
import static org.yuaniho.tag.ObjectIdentifierTag.*;

/**
 * digest algorithm metadata table
 */
final class DigestMetas {

    private DigestMetas(){}

    public static final DigestMeta SHA1_META = DigestMeta.of(
            SHA1,
            20,
            64,
            SHA1_OID
    );

    public static final DigestMeta SHA224_META = DigestMeta.of(
            SHA224,
            28,
            64,
            SHA224_OID
    );

    public static final DigestMeta SHA256_META = DigestMeta.of(
            SHA256,
            32,
            64,
            SHA256_OID
    );

    public static final DigestMeta SHA384_META = DigestMeta.of(
            SHA384,
            48,
            128,
            SHA384_OID
    );

    public static final DigestMeta SHA512_META = DigestMeta.of(
            SHA512,
            64,
            128,
            SHA512_OID
    );

    public static final DigestMeta SHA512_224_META = DigestMeta.of(
            SHA512_224,
            28,
            128,
            SHA512_224_OID
    );

    public static final DigestMeta SHA512_256_META = DigestMeta.of(
            SHA512_256,
            32,
            128,
            SHA512_256_OID
    );

}
