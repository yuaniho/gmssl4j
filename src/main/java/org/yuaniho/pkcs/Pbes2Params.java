package org.yuaniho.pkcs;

import org.yuaniho.core.Bytes;

record Pbes2Params(
        byte[] salt,
        int iterations,
        int keySize,
        byte[] iv,
        byte[] encryptedData) {
    void clear() {
        Bytes.clear(salt);
        Bytes.clear(iv);
        Bytes.clear(encryptedData);
    }
}
