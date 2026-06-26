package org.yuaniho.zuc;

final class Zuc256Core {
    static final int KEY_SIZE = 32;
    static final int IV_SIZE = 23;
    static final int MAC32_SIZE = 4;
    static final int MAC64_SIZE = 8;
    static final int MAC128_SIZE = 16;

    private static final int[][] D = {
            {0x22, 0x2f, 0x24, 0x2a, 0x6d, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x52, 0x10, 0x30},
            {0x22, 0x2f, 0x25, 0x2a, 0x6d, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x52, 0x10, 0x30},
            {0x23, 0x2f, 0x24, 0x2a, 0x6d, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x52, 0x10, 0x30},
            {0x23, 0x2f, 0x25, 0x2a, 0x6d, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x52, 0x10, 0x30}
    };

    private Zuc256Core() {}

    static void init(ZucState state, byte[] key, byte[] iv) {
        init(state, key, iv, 0);
    }

    static void initMac(ZucState state, byte[] key, byte[] iv, int macbits) {
        init(state, key, iv, normalizeMacBits(macbits));
    }

    static int normalizeMacBits(int macbits) {
        if (macbits < 32) {
            macbits = 32;
        } else if (macbits > 64) {
            macbits = 128;
        }
        return (macbits / 32) * 32;
    }

    private static void init(ZucState state, byte[] key, byte[] iv, int macbits) {
        ZucCore.checkSize(key, KEY_SIZE, "Invalid ZUC-256 key length");
        ZucCore.checkSize(iv, IV_SIZE, "Invalid ZUC-256 IV length");

        int iv17 = (iv[17] & 0xff) >>> 2;
        int iv18 = ((iv[17] & 0x03) << 4) | ((iv[18] & 0xff) >>> 4);
        int iv19 = ((iv[18] & 0x0f) << 2) | ((iv[19] & 0xff) >>> 6);
        int iv20 = iv[19] & 0x3f;
        int iv21 = (iv[20] & 0xff) >>> 2;
        int iv22 = ((iv[20] & 0x03) << 4) | ((iv[21] & 0xff) >>> 4);
        int iv23 = ((iv[21] & 0x0f) << 2) | ((iv[22] & 0xff) >>> 6);
        int iv24 = iv[22] & 0x3f;
        int[] d = D[macbits / 32 < 3 ? macbits / 32 : 3];
        int[] lfsr = state.lfsr;

        lfsr[0] = ZucCore.makeU31(key[0], d[0], key[21], key[16]);
        lfsr[1] = ZucCore.makeU31(key[1], d[1], key[22], key[17]);
        lfsr[2] = ZucCore.makeU31(key[2], d[2], key[23], key[18]);
        lfsr[3] = ZucCore.makeU31(key[3], d[3], key[24], key[19]);
        lfsr[4] = ZucCore.makeU31(key[4], d[4], key[25], key[20]);
        lfsr[5] = ZucCore.makeU31(iv[0], d[5] | iv17, key[5], key[26]);
        lfsr[6] = ZucCore.makeU31(iv[1], d[6] | iv18, key[6], key[27]);
        lfsr[7] = ZucCore.makeU31(iv[10], d[7] | iv19, key[7], iv[2]);
        lfsr[8] = ZucCore.makeU31(key[8], d[8] | iv20, iv[3], iv[11]);
        lfsr[9] = ZucCore.makeU31(key[9], d[9] | iv21, iv[12], iv[4]);
        lfsr[10] = ZucCore.makeU31(iv[5], d[10] | iv22, key[10], key[28]);
        lfsr[11] = ZucCore.makeU31(key[11], d[11] | iv23, iv[6], iv[13]);
        lfsr[12] = ZucCore.makeU31(key[12], d[12] | iv24, iv[7], iv[14]);
        lfsr[13] = ZucCore.makeU31(key[13], d[13], iv[15], iv[8]);
        lfsr[14] = ZucCore.makeU31(key[14], d[14] | ((key[31] & 0xff) >>> 4), iv[16], iv[9]);
        lfsr[15] = ZucCore.makeU31(key[15], d[15] | (key[31] & 0x0f), key[30], key[29]);

        ZucCore.initState(state);
    }
}
