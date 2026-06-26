package org.yuaniho.pkcs;

record Pbkdf2Params(
        byte[] salt,
        int iterations,
        int keySize
) {
}
