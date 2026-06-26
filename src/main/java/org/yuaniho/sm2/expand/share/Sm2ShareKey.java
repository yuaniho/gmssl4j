package org.yuaniho.sm2.expand.share;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.sm2.key.Sm2PrivateKey;

public class Sm2ShareKey {
    private final Sm2PrivateKey privateKey;
    private final int index;
    private final int totalCount;

    public Sm2ShareKey(Sm2PrivateKey privateKey, int index, int totalCount) {
        if (privateKey == null || totalCount <= 0 || totalCount > Sm2ShareKeyUtil.MAX_SHARES
                || index < 0 || index >= totalCount) {
            throw new GmSSLException("Invalid SM2 share key");
        }
        this.privateKey = new Sm2PrivateKey(privateKey.curve(), privateKey.valueRef());
        this.index = index;
        this.totalCount = totalCount;
    }

    public Sm2PrivateKey privateKey() {
        return new Sm2PrivateKey(privateKey.curve(), privateKey.valueRef());
    }

    public Sm2PrivateKey privateKeyRef() {
        return privateKey;
    }

    public int index() {
        return index;
    }

    public int totalCount() {
        return totalCount;
    }
}
