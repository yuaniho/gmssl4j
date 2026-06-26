package org.yuaniho.crypto.cipher.block;

import static org.yuaniho.tag.AlgorithmTag.AES;

/**
 * block cipher metadata table
 */
final class BlockCipherMetas {
    private BlockCipherMetas() {
    }

    public static final BlockCipherMeta AES_META = BlockCipherMeta.of(AES, 16, 16, 24, 32);
}
