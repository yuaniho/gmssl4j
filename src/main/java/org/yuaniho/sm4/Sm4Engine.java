package org.yuaniho.sm4;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.cipher.block.BlockEngine;

import static org.yuaniho.core.Endian.*;

final class Sm4Engine implements BlockEngine {
    private static final int KEY_SIZE = Sm4Support.KEY_SIZE;
    private static final int BLOCK_SIZE = Sm4Support.BLOCK_SIZE;
    private static final int ROUNDS = 32;

    private static final int[] FK = {
            0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc
    };

    private static final int[] CK = {
            0x00070e15, 0x1c232a31, 0x383f464d, 0x545b6269,
            0x70777e85, 0x8c939aa1, 0xa8afb6bd, 0xc4cbd2d9,
            0xe0e7eef5, 0xfc030a11, 0x181f262d, 0x343b4249,
            0x50575e65, 0x6c737a81, 0x888f969d, 0xa4abb2b9,
            0xc0c7ced5, 0xdce3eaf1, 0xf8ff060d, 0x141b2229,
            0x30373e45, 0x4c535a61, 0x686f767d, 0x848b9299,
            0xa0a7aeb5, 0xbcc3cad1, 0xd8dfe6ed, 0xf4fb0209,
            0x10171e25, 0x2c333a41, 0x484f565d, 0x646b7279
    };

    private static final int[] SBOX = {
            0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7,
            0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
            0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3,
            0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
            0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a,
            0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
            0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95,
            0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
            0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba,
            0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
            0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b,
            0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
            0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2,
            0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
            0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52,
            0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
            0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5,
            0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
            0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55,
            0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
            0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60,
            0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
            0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f,
            0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
            0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f,
            0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
            0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd,
            0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
            0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e,
            0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
            0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20,
            0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48
    };

    private static final int[] T0 = new int[256];
    private static final int[] T1 = new int[256];
    private static final int[] T2 = new int[256];
    private static final int[] T3 = new int[256];
    private static final int[] TP0 = new int[256];
    private static final int[] TP1 = new int[256];
    private static final int[] TP2 = new int[256];
    private static final int[] TP3 = new int[256];

    static {
        for (int i = 0; i < 256; i++) {
            int s = SBOX[i];
            T0[i] = l(s << 24);
            T1[i] = l(s << 16);
            T2[i] = l(s << 8);
            T3[i] = l(s);
            TP0[i] = lPrime(s << 24);
            TP1[i] = lPrime(s << 16);
            TP2[i] = lPrime(s << 8);
            TP3[i] = lPrime(s);
        }
    }

    private int rk0;
    private int rk1;
    private int rk2;
    private int rk3;
    private int rk4;
    private int rk5;
    private int rk6;
    private int rk7;
    private int rk8;
    private int rk9;
    private int rk10;
    private int rk11;
    private int rk12;
    private int rk13;
    private int rk14;
    private int rk15;
    private int rk16;
    private int rk17;
    private int rk18;
    private int rk19;
    private int rk20;
    private int rk21;
    private int rk22;
    private int rk23;
    private int rk24;
    private int rk25;
    private int rk26;
    private int rk27;
    private int rk28;
    private int rk29;
    private int rk30;
    private int rk31;

    @Override
    public void init(boolean forEncryption, byte[] key) {
        if (key == null || key.length != KEY_SIZE) {
            throw new GmSSLException("Invalid SM4 key");
        }
        init(forEncryption, key, 0);
    }

    public void init(boolean forEncryption, byte[] key, int offset) {
        if (key == null || offset < 0 || KEY_SIZE > key.length - offset) {
            throw new GmSSLException("Invalid SM4 key");
        }

        int x0 = getUint32BE(key, offset) ^ FK[0];
        int x1 = getUint32BE(key, offset + 4) ^ FK[1];
        int x2 = getUint32BE(key, offset + 8) ^ FK[2];
        int x3 = getUint32BE(key, offset + 12) ^ FK[3];

        int keyIndex = forEncryption ? 0 : ROUNDS - 1;
        int keyStep = forEncryption ? 1 : -1;

        for (int i = 0; i < ROUNDS; i++) {
            int x4 = x0 ^ tPrime(x1 ^ x2 ^ x3 ^ CK[i]);
            setRoundKey(keyIndex, x4);
            keyIndex += keyStep;

            x0 = x1;
            x1 = x2;
            x2 = x3;
            x3 = x4;
        }
    }

    @Override
    public void cryptBlock(byte[] input, int inputOffset, byte[] output, int outputOffset) {
        int x0 = getUint32BE(input, inputOffset);
        int x1 = getUint32BE(input, inputOffset + 4);
        int x2 = getUint32BE(input, inputOffset + 8);
        int x3 = getUint32BE(input, inputOffset + 12);

        x0 ^= t(x1 ^ x2 ^ x3 ^ rk0);
        x1 ^= t(x2 ^ x3 ^ x0 ^ rk1);
        x2 ^= t(x3 ^ x0 ^ x1 ^ rk2);
        x3 ^= t(x0 ^ x1 ^ x2 ^ rk3);
        x0 ^= t(x1 ^ x2 ^ x3 ^ rk4);
        x1 ^= t(x2 ^ x3 ^ x0 ^ rk5);
        x2 ^= t(x3 ^ x0 ^ x1 ^ rk6);
        x3 ^= t(x0 ^ x1 ^ x2 ^ rk7);
        x0 ^= t(x1 ^ x2 ^ x3 ^ rk8);
        x1 ^= t(x2 ^ x3 ^ x0 ^ rk9);
        x2 ^= t(x3 ^ x0 ^ x1 ^ rk10);
        x3 ^= t(x0 ^ x1 ^ x2 ^ rk11);
        x0 ^= t(x1 ^ x2 ^ x3 ^ rk12);
        x1 ^= t(x2 ^ x3 ^ x0 ^ rk13);
        x2 ^= t(x3 ^ x0 ^ x1 ^ rk14);
        x3 ^= t(x0 ^ x1 ^ x2 ^ rk15);
        x0 ^= t(x1 ^ x2 ^ x3 ^ rk16);
        x1 ^= t(x2 ^ x3 ^ x0 ^ rk17);
        x2 ^= t(x3 ^ x0 ^ x1 ^ rk18);
        x3 ^= t(x0 ^ x1 ^ x2 ^ rk19);
        x0 ^= t(x1 ^ x2 ^ x3 ^ rk20);
        x1 ^= t(x2 ^ x3 ^ x0 ^ rk21);
        x2 ^= t(x3 ^ x0 ^ x1 ^ rk22);
        x3 ^= t(x0 ^ x1 ^ x2 ^ rk23);
        x0 ^= t(x1 ^ x2 ^ x3 ^ rk24);
        x1 ^= t(x2 ^ x3 ^ x0 ^ rk25);
        x2 ^= t(x3 ^ x0 ^ x1 ^ rk26);
        x3 ^= t(x0 ^ x1 ^ x2 ^ rk27);
        x0 ^= t(x1 ^ x2 ^ x3 ^ rk28);
        x1 ^= t(x2 ^ x3 ^ x0 ^ rk29);
        x2 ^= t(x3 ^ x0 ^ x1 ^ rk30);
        x3 ^= t(x0 ^ x1 ^ x2 ^ rk31);

        putUint32BE(output, outputOffset, x3);
        putUint32BE(output, outputOffset + 4, x2);
        putUint32BE(output, outputOffset + 8, x1);
        putUint32BE(output, outputOffset + 12, x0);
    }

    @Override
    public void cryptBlocks(byte[] input, int inputOffset,
                            byte[] output, int outputOffset,
                            int blockSize, int blocks) {
        if (blockSize != BLOCK_SIZE) {
            throw new GmSSLException("Invalid SM4 block size");
        }

        int length = checkedBlocksLength(blocks);
        Bytes.checkRange(input, inputOffset, length);
        Bytes.checkRange(output, outputOffset, length);

        int groups4 = blocks / 4;
        int remain = blocks % 4;

        if (groups4 > 0) {
            cryptBlocks4(input, inputOffset, output, outputOffset, groups4);
            inputOffset += groups4 * 64;
            outputOffset += groups4 * 64;
        }

        for (int i = 0; i < remain; i++) {
            cryptBlock(input, inputOffset, output, outputOffset);
            inputOffset += BLOCK_SIZE;
            outputOffset += BLOCK_SIZE;
        }
    }

    @Override
    public void reset() {
        rk0 = 0;
        rk1 = 0;
        rk2 = 0;
        rk3 = 0;
        rk4 = 0;
        rk5 = 0;
        rk6 = 0;
        rk7 = 0;
        rk8 = 0;
        rk9 = 0;
        rk10 = 0;
        rk11 = 0;
        rk12 = 0;
        rk13 = 0;
        rk14 = 0;
        rk15 = 0;
        rk16 = 0;
        rk17 = 0;
        rk18 = 0;
        rk19 = 0;
        rk20 = 0;
        rk21 = 0;
        rk22 = 0;
        rk23 = 0;
        rk24 = 0;
        rk25 = 0;
        rk26 = 0;
        rk27 = 0;
        rk28 = 0;
        rk29 = 0;
        rk30 = 0;
        rk31 = 0;
    }

    private void setRoundKey(int index, int value) {
        switch (index) {
            case 0 -> rk0 = value;
            case 1 -> rk1 = value;
            case 2 -> rk2 = value;
            case 3 -> rk3 = value;
            case 4 -> rk4 = value;
            case 5 -> rk5 = value;
            case 6 -> rk6 = value;
            case 7 -> rk7 = value;
            case 8 -> rk8 = value;
            case 9 -> rk9 = value;
            case 10 -> rk10 = value;
            case 11 -> rk11 = value;
            case 12 -> rk12 = value;
            case 13 -> rk13 = value;
            case 14 -> rk14 = value;
            case 15 -> rk15 = value;
            case 16 -> rk16 = value;
            case 17 -> rk17 = value;
            case 18 -> rk18 = value;
            case 19 -> rk19 = value;
            case 20 -> rk20 = value;
            case 21 -> rk21 = value;
            case 22 -> rk22 = value;
            case 23 -> rk23 = value;
            case 24 -> rk24 = value;
            case 25 -> rk25 = value;
            case 26 -> rk26 = value;
            case 27 -> rk27 = value;
            case 28 -> rk28 = value;
            case 29 -> rk29 = value;
            case 30 -> rk30 = value;
            case 31 -> rk31 = value;
            default -> throw new GmSSLException("Invalid SM4 round key index");
        }
    }

    private static int checkedBlocksLength(int blocks) {
        if (blocks < 0) {
            throw new GmSSLException("Invalid SM4 block count");
        }

        long length = (long) BLOCK_SIZE * blocks;
        if (length > Integer.MAX_VALUE) {
            throw new GmSSLException("SM4 block input too large");
        }
        return (int) length;
    }

    private static int t(int x) {
        return T0[x >>> 24]
                ^ T1[(x >>> 16) & 0xff]
                ^ T2[(x >>> 8) & 0xff]
                ^ T3[x & 0xff];
    }

    private static int tPrime(int x) {
        return TP0[x >>> 24]
                ^ TP1[(x >>> 16) & 0xff]
                ^ TP2[(x >>> 8) & 0xff]
                ^ TP3[x & 0xff];
    }

    private static int l(int x) {
        return x
                ^ Integer.rotateLeft(x, 2)
                ^ Integer.rotateLeft(x, 10)
                ^ Integer.rotateLeft(x, 18)
                ^ Integer.rotateLeft(x, 24);
    }

    private static int lPrime(int x) {
        return x
                ^ Integer.rotateLeft(x, 13)
                ^ Integer.rotateLeft(x, 23);
    }

//    private static int getUint32BE(byte[] b, int off) {
//        return ((b[off] & 0xff) << 24)
//                | ((b[off + 1] & 0xff) << 16)
//                | ((b[off + 2] & 0xff) << 8)
//                | (b[off + 3] & 0xff);
//    }
//
//    private static void putUint32BE(byte[] b, int off, int v) {
//        b[off] = (byte) (v >>> 24);
//        b[off + 1] = (byte) (v >>> 16);
//        b[off + 2] = (byte) (v >>> 8);
//        b[off + 3] = (byte) v;
//    }
private void cryptBlocks4(byte[] input, int inputOffset,
                          byte[] output, int outputOffset,
                          int groups) {
    for (int g = 0; g < groups; g++) {
        int a0 = getUint32BE(input, inputOffset);
        int a1 = getUint32BE(input, inputOffset + 4);
        int a2 = getUint32BE(input, inputOffset + 8);
        int a3 = getUint32BE(input, inputOffset + 12);

        int b0 = getUint32BE(input, inputOffset + 16);
        int b1 = getUint32BE(input, inputOffset + 20);
        int b2 = getUint32BE(input, inputOffset + 24);
        int b3 = getUint32BE(input, inputOffset + 28);

        int c0 = getUint32BE(input, inputOffset + 32);
        int c1 = getUint32BE(input, inputOffset + 36);
        int c2 = getUint32BE(input, inputOffset + 40);
        int c3 = getUint32BE(input, inputOffset + 44);

        int d0 = getUint32BE(input, inputOffset + 48);
        int d1 = getUint32BE(input, inputOffset + 52);
        int d2 = getUint32BE(input, inputOffset + 56);
        int d3 = getUint32BE(input, inputOffset + 60);

        a0 ^= t(a1 ^ a2 ^ a3 ^ rk0);
        b0 ^= t(b1 ^ b2 ^ b3 ^ rk0);
        c0 ^= t(c1 ^ c2 ^ c3 ^ rk0);
        d0 ^= t(d1 ^ d2 ^ d3 ^ rk0);

        a1 ^= t(a2 ^ a3 ^ a0 ^ rk1);
        b1 ^= t(b2 ^ b3 ^ b0 ^ rk1);
        c1 ^= t(c2 ^ c3 ^ c0 ^ rk1);
        d1 ^= t(d2 ^ d3 ^ d0 ^ rk1);

        a2 ^= t(a3 ^ a0 ^ a1 ^ rk2);
        b2 ^= t(b3 ^ b0 ^ b1 ^ rk2);
        c2 ^= t(c3 ^ c0 ^ c1 ^ rk2);
        d2 ^= t(d3 ^ d0 ^ d1 ^ rk2);

        a3 ^= t(a0 ^ a1 ^ a2 ^ rk3);
        b3 ^= t(b0 ^ b1 ^ b2 ^ rk3);
        c3 ^= t(c0 ^ c1 ^ c2 ^ rk3);
        d3 ^= t(d0 ^ d1 ^ d2 ^ rk3);

        a0 ^= t(a1 ^ a2 ^ a3 ^ rk4);
        b0 ^= t(b1 ^ b2 ^ b3 ^ rk4);
        c0 ^= t(c1 ^ c2 ^ c3 ^ rk4);
        d0 ^= t(d1 ^ d2 ^ d3 ^ rk4);

        a1 ^= t(a2 ^ a3 ^ a0 ^ rk5);
        b1 ^= t(b2 ^ b3 ^ b0 ^ rk5);
        c1 ^= t(c2 ^ c3 ^ c0 ^ rk5);
        d1 ^= t(d2 ^ d3 ^ d0 ^ rk5);

        a2 ^= t(a3 ^ a0 ^ a1 ^ rk6);
        b2 ^= t(b3 ^ b0 ^ b1 ^ rk6);
        c2 ^= t(c3 ^ c0 ^ c1 ^ rk6);
        d2 ^= t(d3 ^ d0 ^ d1 ^ rk6);

        a3 ^= t(a0 ^ a1 ^ a2 ^ rk7);
        b3 ^= t(b0 ^ b1 ^ b2 ^ rk7);
        c3 ^= t(c0 ^ c1 ^ c2 ^ rk7);
        d3 ^= t(d0 ^ d1 ^ d2 ^ rk7);

        a0 ^= t(a1 ^ a2 ^ a3 ^ rk8);
        b0 ^= t(b1 ^ b2 ^ b3 ^ rk8);
        c0 ^= t(c1 ^ c2 ^ c3 ^ rk8);
        d0 ^= t(d1 ^ d2 ^ d3 ^ rk8);

        a1 ^= t(a2 ^ a3 ^ a0 ^ rk9);
        b1 ^= t(b2 ^ b3 ^ b0 ^ rk9);
        c1 ^= t(c2 ^ c3 ^ c0 ^ rk9);
        d1 ^= t(d2 ^ d3 ^ d0 ^ rk9);

        a2 ^= t(a3 ^ a0 ^ a1 ^ rk10);
        b2 ^= t(b3 ^ b0 ^ b1 ^ rk10);
        c2 ^= t(c3 ^ c0 ^ c1 ^ rk10);
        d2 ^= t(d3 ^ d0 ^ d1 ^ rk10);

        a3 ^= t(a0 ^ a1 ^ a2 ^ rk11);
        b3 ^= t(b0 ^ b1 ^ b2 ^ rk11);
        c3 ^= t(c0 ^ c1 ^ c2 ^ rk11);
        d3 ^= t(d0 ^ d1 ^ d2 ^ rk11);

        a0 ^= t(a1 ^ a2 ^ a3 ^ rk12);
        b0 ^= t(b1 ^ b2 ^ b3 ^ rk12);
        c0 ^= t(c1 ^ c2 ^ c3 ^ rk12);
        d0 ^= t(d1 ^ d2 ^ d3 ^ rk12);

        a1 ^= t(a2 ^ a3 ^ a0 ^ rk13);
        b1 ^= t(b2 ^ b3 ^ b0 ^ rk13);
        c1 ^= t(c2 ^ c3 ^ c0 ^ rk13);
        d1 ^= t(d2 ^ d3 ^ d0 ^ rk13);

        a2 ^= t(a3 ^ a0 ^ a1 ^ rk14);
        b2 ^= t(b3 ^ b0 ^ b1 ^ rk14);
        c2 ^= t(c3 ^ c0 ^ c1 ^ rk14);
        d2 ^= t(d3 ^ d0 ^ d1 ^ rk14);

        a3 ^= t(a0 ^ a1 ^ a2 ^ rk15);
        b3 ^= t(b0 ^ b1 ^ b2 ^ rk15);
        c3 ^= t(c0 ^ c1 ^ c2 ^ rk15);
        d3 ^= t(d0 ^ d1 ^ d2 ^ rk15);

        a0 ^= t(a1 ^ a2 ^ a3 ^ rk16);
        b0 ^= t(b1 ^ b2 ^ b3 ^ rk16);
        c0 ^= t(c1 ^ c2 ^ c3 ^ rk16);
        d0 ^= t(d1 ^ d2 ^ d3 ^ rk16);

        a1 ^= t(a2 ^ a3 ^ a0 ^ rk17);
        b1 ^= t(b2 ^ b3 ^ b0 ^ rk17);
        c1 ^= t(c2 ^ c3 ^ c0 ^ rk17);
        d1 ^= t(d2 ^ d3 ^ d0 ^ rk17);

        a2 ^= t(a3 ^ a0 ^ a1 ^ rk18);
        b2 ^= t(b3 ^ b0 ^ b1 ^ rk18);
        c2 ^= t(c3 ^ c0 ^ c1 ^ rk18);
        d2 ^= t(d3 ^ d0 ^ d1 ^ rk18);

        a3 ^= t(a0 ^ a1 ^ a2 ^ rk19);
        b3 ^= t(b0 ^ b1 ^ b2 ^ rk19);
        c3 ^= t(c0 ^ c1 ^ c2 ^ rk19);
        d3 ^= t(d0 ^ d1 ^ d2 ^ rk19);

        a0 ^= t(a1 ^ a2 ^ a3 ^ rk20);
        b0 ^= t(b1 ^ b2 ^ b3 ^ rk20);
        c0 ^= t(c1 ^ c2 ^ c3 ^ rk20);
        d0 ^= t(d1 ^ d2 ^ d3 ^ rk20);

        a1 ^= t(a2 ^ a3 ^ a0 ^ rk21);
        b1 ^= t(b2 ^ b3 ^ b0 ^ rk21);
        c1 ^= t(c2 ^ c3 ^ c0 ^ rk21);
        d1 ^= t(d2 ^ d3 ^ d0 ^ rk21);

        a2 ^= t(a3 ^ a0 ^ a1 ^ rk22);
        b2 ^= t(b3 ^ b0 ^ b1 ^ rk22);
        c2 ^= t(c3 ^ c0 ^ c1 ^ rk22);
        d2 ^= t(d3 ^ d0 ^ d1 ^ rk22);

        a3 ^= t(a0 ^ a1 ^ a2 ^ rk23);
        b3 ^= t(b0 ^ b1 ^ b2 ^ rk23);
        c3 ^= t(c0 ^ c1 ^ c2 ^ rk23);
        d3 ^= t(d0 ^ d1 ^ d2 ^ rk23);

        a0 ^= t(a1 ^ a2 ^ a3 ^ rk24);
        b0 ^= t(b1 ^ b2 ^ b3 ^ rk24);
        c0 ^= t(c1 ^ c2 ^ c3 ^ rk24);
        d0 ^= t(d1 ^ d2 ^ d3 ^ rk24);

        a1 ^= t(a2 ^ a3 ^ a0 ^ rk25);
        b1 ^= t(b2 ^ b3 ^ b0 ^ rk25);
        c1 ^= t(c2 ^ c3 ^ c0 ^ rk25);
        d1 ^= t(d2 ^ d3 ^ d0 ^ rk25);

        a2 ^= t(a3 ^ a0 ^ a1 ^ rk26);
        b2 ^= t(b3 ^ b0 ^ b1 ^ rk26);
        c2 ^= t(c3 ^ c0 ^ c1 ^ rk26);
        d2 ^= t(d3 ^ d0 ^ d1 ^ rk26);

        a3 ^= t(a0 ^ a1 ^ a2 ^ rk27);
        b3 ^= t(b0 ^ b1 ^ b2 ^ rk27);
        c3 ^= t(c0 ^ c1 ^ c2 ^ rk27);
        d3 ^= t(d0 ^ d1 ^ d2 ^ rk27);

        a0 ^= t(a1 ^ a2 ^ a3 ^ rk28);
        b0 ^= t(b1 ^ b2 ^ b3 ^ rk28);
        c0 ^= t(c1 ^ c2 ^ c3 ^ rk28);
        d0 ^= t(d1 ^ d2 ^ d3 ^ rk28);

        a1 ^= t(a2 ^ a3 ^ a0 ^ rk29);
        b1 ^= t(b2 ^ b3 ^ b0 ^ rk29);
        c1 ^= t(c2 ^ c3 ^ c0 ^ rk29);
        d1 ^= t(d2 ^ d3 ^ d0 ^ rk29);

        a2 ^= t(a3 ^ a0 ^ a1 ^ rk30);
        b2 ^= t(b3 ^ b0 ^ b1 ^ rk30);
        c2 ^= t(c3 ^ c0 ^ c1 ^ rk30);
        d2 ^= t(d3 ^ d0 ^ d1 ^ rk30);

        a3 ^= t(a0 ^ a1 ^ a2 ^ rk31);
        b3 ^= t(b0 ^ b1 ^ b2 ^ rk31);
        c3 ^= t(c0 ^ c1 ^ c2 ^ rk31);
        d3 ^= t(d0 ^ d1 ^ d2 ^ rk31);

        putUint32BE(output, outputOffset, a3);
        putUint32BE(output, outputOffset + 4, a2);
        putUint32BE(output, outputOffset + 8, a1);
        putUint32BE(output, outputOffset + 12, a0);

        putUint32BE(output, outputOffset + 16, b3);
        putUint32BE(output, outputOffset + 20, b2);
        putUint32BE(output, outputOffset + 24, b1);
        putUint32BE(output, outputOffset + 28, b0);

        putUint32BE(output, outputOffset + 32, c3);
        putUint32BE(output, outputOffset + 36, c2);
        putUint32BE(output, outputOffset + 40, c1);
        putUint32BE(output, outputOffset + 44, c0);

        putUint32BE(output, outputOffset + 48, d3);
        putUint32BE(output, outputOffset + 52, d2);
        putUint32BE(output, outputOffset + 56, d1);
        putUint32BE(output, outputOffset + 60, d0);

        inputOffset += 64;
        outputOffset += 64;
    }
}
}
