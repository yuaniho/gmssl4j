package org.yuaniho.zuc;

import org.yuaniho.core.GmSSLException;

final class Zuc128Core {
    static final int KEY_SIZE = 16;
    static final int IV_SIZE = 16;
    static final int MAC_SIZE = 4;

    private static final int[] KD = {
            0x44d7, 0x26bc, 0x626b, 0x135e, 0x5789, 0x35e2, 0x7135, 0x09af,
            0x4d78, 0x2f13, 0x6bc4, 0x1af1, 0x5e26, 0x3c4d, 0x789a, 0x47ac
    };

    private Zuc128Core() {}

    static void init(ZucState state, byte[] key, byte[] iv) {
        ZucCore.checkSize(key, KEY_SIZE, "Invalid ZUC-128 key length");
        ZucCore.checkSize(iv, IV_SIZE, "Invalid ZUC-128 IV length");

        int[] lfsr = state.lfsr;
        for (int i = 0; i < 16; i++) {
            lfsr[i] = ZucCore.makeU31(key[i], KD[i], iv[i]);
        }

        ZucCore.initState(state);
    }

    static void setEeaKey(ZucState state, byte[] key, int count, int bearer, int direction) {
        checkBearer(bearer);
        checkDirection(direction);

        byte[] iv = new byte[IV_SIZE];
        iv[0] = iv[8] = (byte) (count >>> 24);
        iv[1] = iv[9] = (byte) (count >>> 16);
        iv[2] = iv[10] = (byte) (count >>> 8);
        iv[3] = iv[11] = (byte) count;
        iv[4] = iv[12] = (byte) (((bearer << 1) | (direction & 1)) << 2);
        init(state, key, iv);
    }

    static byte[] eiaIv(int count, int bearer, int direction) {
        checkBearer(bearer);
        checkDirection(direction);

        byte[] iv = new byte[IV_SIZE];
        iv[0] = (byte) (count >>> 24);
        iv[1] = iv[9] = (byte) (count >>> 16);
        iv[2] = iv[10] = (byte) (count >>> 8);
        iv[3] = iv[11] = (byte) count;
        iv[4] = iv[12] = (byte) (bearer << 3);
        iv[8] = (byte) (iv[0] ^ (direction << 7));
        iv[14] = (byte) (direction << 7);
        return iv;
    }

    private static void checkBearer(int bearer) {
        if ((bearer & ~0x1f) != 0) {
            throw new GmSSLException("Invalid ZUC bearer");
        }
    }

    private static void checkDirection(int direction) {
        if ((direction & ~1) != 0) {
            throw new GmSSLException("Invalid ZUC direction");
        }
    }
}
