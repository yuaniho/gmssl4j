package org.yuaniho.sm4;

import org.yuaniho.crypto.cipher.block.BlockCipherMeta;
import org.yuaniho.crypto.cipher.block.BlockCiphers;

import static org.yuaniho.tag.AlgorithmTag.SM4;

public final class Sm4BlockCipherMeta {
    public static final BlockCipherMeta SM4_META = BlockCipherMeta.of(
            SM4,
            Sm4Support.BLOCK_SIZE,
            Sm4Support.KEY_SIZE
    );

    static {
        BlockCiphers.registerEngine(SM4_META, Sm4Engine::new);
    }

    public static void register() {
    }

    private Sm4BlockCipherMeta() {
    }
}
