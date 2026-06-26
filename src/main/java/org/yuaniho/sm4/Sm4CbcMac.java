package org.yuaniho.sm4;

import org.yuaniho.core.Bytes;

public final class Sm4CbcMac {
    public static final int MAC_SIZE = Sm4Support.BLOCK_SIZE;

    private final Sm4Engine engine = new Sm4Engine();
    private final byte[] chain = new byte[Sm4Support.BLOCK_SIZE];
    private int chainLen;

    public Sm4CbcMac(byte[] key) {
        engine.init(true, key);
    }

    public void update(byte[] input) {
        update(input, 0, input.length);
    }

    public void update(byte[] input, int offset, int length) {
        Bytes.checkRange(input, offset, length);

        while (length > 0) {
            int fill = Math.min(length, Sm4Support.BLOCK_SIZE - chainLen);
            for (int i = 0; i < fill; i++) {
                chain[chainLen + i] ^= input[offset + i];
            }

            chainLen += fill;
            offset += fill;
            length -= fill;

            if (chainLen == Sm4Support.BLOCK_SIZE) {
                engine.cryptBlock(chain, 0, chain, 0);
                chainLen = 0;
            }
        }
    }

    public byte[] doFinal() {
        byte[] output = new byte[MAC_SIZE];
        doFinal(output, 0);
        return output;
    }

    public int doFinal(byte[] output, int offset) {
        Bytes.checkRange(output, offset, MAC_SIZE);

        if (chainLen > 0) {
            engine.cryptBlock(chain, 0, chain, 0);
        }

        System.arraycopy(chain, 0, output, offset, MAC_SIZE);
        reset();
        return MAC_SIZE;
    }

    public void reset() {
        Bytes.clear(chain);
        chainLen = 0;
    }
}
