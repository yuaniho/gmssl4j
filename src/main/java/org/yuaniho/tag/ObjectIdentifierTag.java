package org.yuaniho.tag;

import org.yuaniho.core.ObjectIdentifier;

/**
 * algorithm OID table
 */
public class ObjectIdentifierTag {
    private ObjectIdentifierTag() {}

    public static final ObjectIdentifier SHA1_OID = ObjectIdentifier.of(1, 3, 14, 3, 2, 26);
    public static final ObjectIdentifier SHA224_OID = ObjectIdentifier.of(2, 16, 840, 1, 101, 3, 4, 2, 4);
    public static final ObjectIdentifier SHA256_OID = ObjectIdentifier.of(2, 16, 840, 1, 101, 3, 4, 2, 1);
    public static final ObjectIdentifier SHA384_OID = ObjectIdentifier.of(2, 16, 840, 1, 101, 3, 4, 2, 2);
    public static final ObjectIdentifier SHA512_OID = ObjectIdentifier.of(2, 16, 840, 1, 101, 3, 4, 2, 3);
    public static final ObjectIdentifier SHA512_224_OID = ObjectIdentifier.of(2, 16, 840, 1, 101, 3, 4, 2, 5);
    public static final ObjectIdentifier SHA512_256_OID = ObjectIdentifier.of(2, 16, 840, 1, 101, 3, 4, 2, 6);
    public static final ObjectIdentifier SM3_OID = ObjectIdentifier.of(1, 2, 156, 10197, 1, 401);
    public static final ObjectIdentifier HMAC_SM3_OID = ObjectIdentifier.of(1, 2, 156, 10197, 1, 401, 2);
    public static final ObjectIdentifier SM4_OID = ObjectIdentifier.of(1, 2, 156, 10197, 1, 104);
    public static final ObjectIdentifier SM4_ECB_OID = ObjectIdentifier.of(1, 2, 156, 10197, 1, 104, 1);
    public static final ObjectIdentifier SM4_CBC_OID = ObjectIdentifier.of(1, 2, 156, 10197, 1, 104, 2);
    public static final ObjectIdentifier PBKDF2_OID = ObjectIdentifier.of(1, 2, 840, 113549, 1, 5, 12);
    public static final ObjectIdentifier PBES2_OID = ObjectIdentifier.of(1, 2, 840, 113549, 1, 5, 13);
    public static final ObjectIdentifier EC_PUBLIC_KEY_OID = ObjectIdentifier.of(1, 2, 840, 10045, 2, 1);
    public static final ObjectIdentifier SM2_OID = ObjectIdentifier.of(1, 2, 156, 10197, 1, 301);
    public static final ObjectIdentifier SM2_SIGN_OID = ObjectIdentifier.of(1, 2, 156, 10197, 1, 301, 1);
    public static final ObjectIdentifier SM2_KEY_AGREEMENT_OID = ObjectIdentifier.of(1, 2, 156, 10197, 1, 301, 2);
    public static final ObjectIdentifier SM2_ENCRYPT_OID = ObjectIdentifier.of(1, 2, 156, 10197, 1, 301, 3);
    public static final ObjectIdentifier SM2_SIGN_WITH_SM3_OID = ObjectIdentifier.of(1, 2, 156, 10197, 1, 501);
    public static final ObjectIdentifier SM9_OID = ObjectIdentifier.of(1, 2, 156, 10197, 1, 302);
    public static final ObjectIdentifier SM9_SIGN_OID = ObjectIdentifier.of(1, 2, 156, 10197, 1, 302, 1);
    public static final ObjectIdentifier SM9_KEY_EXCHANGE_OID = ObjectIdentifier.of(1, 2, 156, 10197, 1, 302, 2);
    public static final ObjectIdentifier SM9_ENCRYPT_OID = ObjectIdentifier.of(1, 2, 156, 10197, 1, 302, 3);
}
