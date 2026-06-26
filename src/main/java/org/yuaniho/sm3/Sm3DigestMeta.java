package org.yuaniho.sm3;

import org.yuaniho.crypto.digest.DigestMeta;
import org.yuaniho.crypto.digest.Digests;

import static org.yuaniho.tag.AlgorithmTag.SM3;
import static org.yuaniho.tag.ObjectIdentifierTag.SM3_OID;

public final class Sm3DigestMeta {

    public static final DigestMeta SM3_META = DigestMeta.of(
            SM3,
            32,
            64,
            SM3_OID
    );

    /*
      register the sm3 digest algorithm
     */
    static {
        Digests.register(SM3_META, Sm3Digest::new);
    }

    public static void register() {}

    private Sm3DigestMeta() {}
}
