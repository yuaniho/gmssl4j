package org.yuaniho.zuc;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;

import java.util.Arrays;

final class ZucCore {
    private static final int[] S0 = {
            0x3e, 0x72, 0x5b, 0x47, 0xca, 0xe0, 0x00, 0x33, 0x04, 0xd1, 0x54, 0x98, 0x09, 0xb9, 0x6d, 0xcb,
            0x7b, 0x1b, 0xf9, 0x32, 0xaf, 0x9d, 0x6a, 0xa5, 0xb8, 0x2d, 0xfc, 0x1d, 0x08, 0x53, 0x03, 0x90,
            0x4d, 0x4e, 0x84, 0x99, 0xe4, 0xce, 0xd9, 0x91, 0xdd, 0xb6, 0x85, 0x48, 0x8b, 0x29, 0x6e, 0xac,
            0xcd, 0xc1, 0xf8, 0x1e, 0x73, 0x43, 0x69, 0xc6, 0xb5, 0xbd, 0xfd, 0x39, 0x63, 0x20, 0xd4, 0x38,
            0x76, 0x7d, 0xb2, 0xa7, 0xcf, 0xed, 0x57, 0xc5, 0xf3, 0x2c, 0xbb, 0x14, 0x21, 0x06, 0x55, 0x9b,
            0xe3, 0xef, 0x5e, 0x31, 0x4f, 0x7f, 0x5a, 0xa4, 0x0d, 0x82, 0x51, 0x49, 0x5f, 0xba, 0x58, 0x1c,
            0x4a, 0x16, 0xd5, 0x17, 0xa8, 0x92, 0x24, 0x1f, 0x8c, 0xff, 0xd8, 0xae, 0x2e, 0x01, 0xd3, 0xad,
            0x3b, 0x4b, 0xda, 0x46, 0xeb, 0xc9, 0xde, 0x9a, 0x8f, 0x87, 0xd7, 0x3a, 0x80, 0x6f, 0x2f, 0xc8,
            0xb1, 0xb4, 0x37, 0xf7, 0x0a, 0x22, 0x13, 0x28, 0x7c, 0xcc, 0x3c, 0x89, 0xc7, 0xc3, 0x96, 0x56,
            0x07, 0xbf, 0x7e, 0xf0, 0x0b, 0x2b, 0x97, 0x52, 0x35, 0x41, 0x79, 0x61, 0xa6, 0x4c, 0x10, 0xfe,
            0xbc, 0x26, 0x95, 0x88, 0x8a, 0xb0, 0xa3, 0xfb, 0xc0, 0x18, 0x94, 0xf2, 0xe1, 0xe5, 0xe9, 0x5d,
            0xd0, 0xdc, 0x11, 0x66, 0x64, 0x5c, 0xec, 0x59, 0x42, 0x75, 0x12, 0xf5, 0x74, 0x9c, 0xaa, 0x23,
            0x0e, 0x86, 0xab, 0xbe, 0x2a, 0x02, 0xe7, 0x67, 0xe6, 0x44, 0xa2, 0x6c, 0xc2, 0x93, 0x9f, 0xf1,
            0xf6, 0xfa, 0x36, 0xd2, 0x50, 0x68, 0x9e, 0x62, 0x71, 0x15, 0x3d, 0xd6, 0x40, 0xc4, 0xe2, 0x0f,
            0x8e, 0x83, 0x77, 0x6b, 0x25, 0x05, 0x3f, 0x0c, 0x30, 0xea, 0x70, 0xb7, 0xa1, 0xe8, 0xa9, 0x65,
            0x8d, 0x27, 0x1a, 0xdb, 0x81, 0xb3, 0xa0, 0xf4, 0x45, 0x7a, 0x19, 0xdf, 0xee, 0x78, 0x34, 0x60
    };

    private static final int[] S1 = {
            0x55, 0xc2, 0x63, 0x71, 0x3b, 0xc8, 0x47, 0x86, 0x9f, 0x3c, 0xda, 0x5b, 0x29, 0xaa, 0xfd, 0x77,
            0x8c, 0xc5, 0x94, 0x0c, 0xa6, 0x1a, 0x13, 0x00, 0xe3, 0xa8, 0x16, 0x72, 0x40, 0xf9, 0xf8, 0x42,
            0x44, 0x26, 0x68, 0x96, 0x81, 0xd9, 0x45, 0x3e, 0x10, 0x76, 0xc6, 0xa7, 0x8b, 0x39, 0x43, 0xe1,
            0x3a, 0xb5, 0x56, 0x2a, 0xc0, 0x6d, 0xb3, 0x05, 0x22, 0x66, 0xbf, 0xdc, 0x0b, 0xfa, 0x62, 0x48,
            0xdd, 0x20, 0x11, 0x06, 0x36, 0xc9, 0xc1, 0xcf, 0xf6, 0x27, 0x52, 0xbb, 0x69, 0xf5, 0xd4, 0x87,
            0x7f, 0x84, 0x4c, 0xd2, 0x9c, 0x57, 0xa4, 0xbc, 0x4f, 0x9a, 0xdf, 0xfe, 0xd6, 0x8d, 0x7a, 0xeb,
            0x2b, 0x53, 0xd8, 0x5c, 0xa1, 0x14, 0x17, 0xfb, 0x23, 0xd5, 0x7d, 0x30, 0x67, 0x73, 0x08, 0x09,
            0xee, 0xb7, 0x70, 0x3f, 0x61, 0xb2, 0x19, 0x8e, 0x4e, 0xe5, 0x4b, 0x93, 0x8f, 0x5d, 0xdb, 0xa9,
            0xad, 0xf1, 0xae, 0x2e, 0xcb, 0x0d, 0xfc, 0xf4, 0x2d, 0x46, 0x6e, 0x1d, 0x97, 0xe8, 0xd1, 0xe9,
            0x4d, 0x37, 0xa5, 0x75, 0x5e, 0x83, 0x9e, 0xab, 0x82, 0x9d, 0xb9, 0x1c, 0xe0, 0xcd, 0x49, 0x89,
            0x01, 0xb6, 0xbd, 0x58, 0x24, 0xa2, 0x5f, 0x38, 0x78, 0x99, 0x15, 0x90, 0x50, 0xb8, 0x95, 0xe4,
            0xd0, 0x91, 0xc7, 0xce, 0xed, 0x0f, 0xb4, 0x6f, 0xa0, 0xcc, 0xf0, 0x02, 0x4a, 0x79, 0xc3, 0xde,
            0xa3, 0xef, 0xea, 0x51, 0xe6, 0x6b, 0x18, 0xec, 0x1b, 0x2c, 0x80, 0xf7, 0x74, 0xe7, 0xff, 0x21,
            0x5a, 0x6a, 0x54, 0x1e, 0x41, 0x31, 0x92, 0x35, 0xc4, 0x33, 0x07, 0x0a, 0xba, 0x7e, 0x0e, 0x34,
            0x88, 0xb1, 0x98, 0x7c, 0xf3, 0x3d, 0x60, 0x6c, 0x7b, 0xca, 0xd3, 0x1f, 0x32, 0x65, 0x04, 0x28,
            0x64, 0xbe, 0x85, 0x9b, 0x2f, 0x59, 0x8a, 0xd7, 0xb0, 0x25, 0xac, 0xaf, 0x12, 0x03, 0xe2, 0xf2
    };

    private static final int[] S0_24 = new int[256];
    private static final int[] S1_16 = new int[256];
    private static final int[] S0_8 = new int[256];

    static {
        for (int i = 0; i < 256; i++) {
            S0_24[i] = S0[i] << 24;
            S1_16[i] = S1[i] << 16;
            S0_8[i] = S0[i] << 8;
        }
    }

    private ZucCore() {}

    static void initState(ZucState state) {
        int r1 = 0;
        int r2 = 0;
        int[] lfsr = state.lfsr;

        for (int i = 0; i < 32; i++) {
            int x0 = ((lfsr[15] & 0x7fff8000) << 1) | (lfsr[14] & 0xffff);
            int x1 = ((lfsr[11] & 0xffff) << 16) | (lfsr[9] >>> 15);
            int x2 = ((lfsr[7] & 0xffff) << 16) | (lfsr[5] >>> 15);
            int w = (x0 ^ r1) + r2;
            long registers = f(r1, r2, x1, x2);
            r1 = (int) (registers >>> 32);
            r2 = (int) registers;
            lfsrWithInitialisationMode(lfsr, w >>> 1);
        }

        int x1 = ((lfsr[11] & 0xffff) << 16) | (lfsr[9] >>> 15);
        int x2 = ((lfsr[7] & 0xffff) << 16) | (lfsr[5] >>> 15);
        long registers = f(r1, r2, x1, x2);
        state.r1 = (int) (registers >>> 32);
        state.r2 = (int) registers;
        lfsrWithWorkMode(lfsr);
    }

    static int generateKeyword(ZucState state) {
        int[] lfsr = state.lfsr;
        int r1 = state.r1;
        int r2 = state.r2;
        int x0 = ((lfsr[15] & 0x7fff8000) << 1) | (lfsr[14] & 0xffff);
        int x1 = ((lfsr[11] & 0xffff) << 16) | (lfsr[9] >>> 15);
        int x2 = ((lfsr[7] & 0xffff) << 16) | (lfsr[5] >>> 15);
        int x3 = ((lfsr[2] & 0xffff) << 16) | (lfsr[0] >>> 15);
        int z = x3 ^ ((x0 ^ r1) + r2);

        long registers = f(r1, r2, x1, x2);
        state.r1 = (int) (registers >>> 32);
        state.r2 = (int) registers;
        lfsrWithWorkMode(lfsr);
        return z;
    }

    static void generateKeystream(ZucState state, int nwords, int[] output, int offset) {
        if (nwords < 0) {
            throw new GmSSLException("Invalid ZUC keystream length");
        }
        checkRange(output, offset, nwords);

        if (nwords == 0) {
            return;
        }

        int[] lfsr = state.lfsr;
        int s0 = lfsr[0];
        int s1 = lfsr[1];
        int s2 = lfsr[2];
        int s3 = lfsr[3];
        int s4 = lfsr[4];
        int s5 = lfsr[5];
        int s6 = lfsr[6];
        int s7 = lfsr[7];
        int s8 = lfsr[8];
        int s9 = lfsr[9];
        int s10 = lfsr[10];
        int s11 = lfsr[11];
        int s12 = lfsr[12];
        int s13 = lfsr[13];
        int s14 = lfsr[14];
        int s15 = lfsr[15];
        int r1 = state.r1;
        int r2 = state.r2;

        for (int i = 0; i < nwords; i++) {
            int x0 = ((s15 & 0x7fff8000) << 1) | (s14 & 0xffff);
            int x1 = ((s11 & 0xffff) << 16) | (s9 >>> 15);
            int x2 = ((s7 & 0xffff) << 16) | (s5 >>> 15);
            int x3 = ((s2 & 0xffff) << 16) | (s0 >>> 15);
            output[offset + i] = x3 ^ ((x0 ^ r1) + r2);

            long registers = f(r1, r2, x1, x2);
            r1 = (int) (registers >>> 32);
            r2 = (int) registers;

            long a = s0;
            a += (long) s0 << 8;
            a += (long) s4 << 20;
            a += (long) s10 << 21;
            a += (long) s13 << 17;
            a += (long) s15 << 15;
            a = (a & 0x7fffffffL) + (a >>> 31);
            int v = (int) ((a & 0x7fffffffL) + (a >>> 31));

            s0 = s1;
            s1 = s2;
            s2 = s3;
            s3 = s4;
            s4 = s5;
            s5 = s6;
            s6 = s7;
            s7 = s8;
            s8 = s9;
            s9 = s10;
            s10 = s11;
            s11 = s12;
            s12 = s13;
            s13 = s14;
            s14 = s15;
            s15 = v;
        }

        lfsr[0] = s0;
        lfsr[1] = s1;
        lfsr[2] = s2;
        lfsr[3] = s3;
        lfsr[4] = s4;
        lfsr[5] = s5;
        lfsr[6] = s6;
        lfsr[7] = s7;
        lfsr[8] = s8;
        lfsr[9] = s9;
        lfsr[10] = s10;
        lfsr[11] = s11;
        lfsr[12] = s12;
        lfsr[13] = s13;
        lfsr[14] = s14;
        lfsr[15] = s15;
        state.r1 = r1;
        state.r2 = r2;
    }

    static void encrypt(ZucState state, byte[] input, int inputOffset, int length, byte[] output, int outputOffset) {
        Bytes.checkRange(input, inputOffset, length);
        Bytes.checkRange(output, outputOffset, length);

        if (length == 0) {
            return;
        }
        if (rangesOverlap(input, inputOffset, output, outputOffset, length)) {
            byte[] copy = Arrays.copyOfRange(input, inputOffset, inputOffset + length);
            encrypt(state, copy, 0, length, output, outputOffset);
            return;
        }

        int[] lfsr = state.lfsr;
        int s0 = lfsr[0];
        int s1 = lfsr[1];
        int s2 = lfsr[2];
        int s3 = lfsr[3];
        int s4 = lfsr[4];
        int s5 = lfsr[5];
        int s6 = lfsr[6];
        int s7 = lfsr[7];
        int s8 = lfsr[8];
        int s9 = lfsr[9];
        int s10 = lfsr[10];
        int s11 = lfsr[11];
        int s12 = lfsr[12];
        int s13 = lfsr[13];
        int s14 = lfsr[14];
        int s15 = lfsr[15];
        int r1 = state.r1;
        int r2 = state.r2;
        int remaining = length;

        while (remaining >= 4) {
            int x0 = ((s15 & 0x7fff8000) << 1) | (s14 & 0xffff);
            int x1 = ((s11 & 0xffff) << 16) | (s9 >>> 15);
            int x2 = ((s7 & 0xffff) << 16) | (s5 >>> 15);
            int x3 = ((s2 & 0xffff) << 16) | (s0 >>> 15);
            int z = (x3 ^ ((x0 ^ r1) + r2)) ^ getIntBE(input, inputOffset);
            putIntBE(output, outputOffset, z);

            long registers = f(r1, r2, x1, x2);
            r1 = (int) (registers >>> 32);
            r2 = (int) registers;

            long a = s0;
            a += (long) s0 << 8;
            a += (long) s4 << 20;
            a += (long) s10 << 21;
            a += (long) s13 << 17;
            a += (long) s15 << 15;
            a = (a & 0x7fffffffL) + (a >>> 31);
            int v = (int) ((a & 0x7fffffffL) + (a >>> 31));

            s0 = s1;
            s1 = s2;
            s2 = s3;
            s3 = s4;
            s4 = s5;
            s5 = s6;
            s6 = s7;
            s7 = s8;
            s8 = s9;
            s9 = s10;
            s10 = s11;
            s11 = s12;
            s12 = s13;
            s13 = s14;
            s14 = s15;
            s15 = v;

            inputOffset += 4;
            outputOffset += 4;
            remaining -= 4;
        }

        if (remaining > 0) {
            int x0 = ((s15 & 0x7fff8000) << 1) | (s14 & 0xffff);
            int x1 = ((s11 & 0xffff) << 16) | (s9 >>> 15);
            int x2 = ((s7 & 0xffff) << 16) | (s5 >>> 15);
            int x3 = ((s2 & 0xffff) << 16) | (s0 >>> 15);
            int z = x3 ^ ((x0 ^ r1) + r2);

            long registers = f(r1, r2, x1, x2);
            r1 = (int) (registers >>> 32);
            r2 = (int) registers;

            long a = s0;
            a += (long) s0 << 8;
            a += (long) s4 << 20;
            a += (long) s10 << 21;
            a += (long) s13 << 17;
            a += (long) s15 << 15;
            a = (a & 0x7fffffffL) + (a >>> 31);
            int v = (int) ((a & 0x7fffffffL) + (a >>> 31));

            s0 = s1;
            s1 = s2;
            s2 = s3;
            s3 = s4;
            s4 = s5;
            s5 = s6;
            s6 = s7;
            s7 = s8;
            s8 = s9;
            s9 = s10;
            s10 = s11;
            s11 = s12;
            s12 = s13;
            s13 = s14;
            s14 = s15;
            s15 = v;

            for (int i = 0; i < remaining; i++) {
                output[outputOffset + i] = (byte) (input[inputOffset + i] ^ (z >>> (24 - i * 8)));
            }
        }

        lfsr[0] = s0;
        lfsr[1] = s1;
        lfsr[2] = s2;
        lfsr[3] = s3;
        lfsr[4] = s4;
        lfsr[5] = s5;
        lfsr[6] = s6;
        lfsr[7] = s7;
        lfsr[8] = s8;
        lfsr[9] = s9;
        lfsr[10] = s10;
        lfsr[11] = s11;
        lfsr[12] = s12;
        lfsr[13] = s13;
        lfsr[14] = s14;
        lfsr[15] = s15;
        state.r1 = r1;
        state.r2 = r2;
    }

    static int makeU31(int a, int b, int c) {
        return ((a & 0xff) << 23) | ((b & 0x7fff) << 8) | (c & 0xff);
    }

    static int makeU31(int a, int b, int c, int d) {
        return ((a & 0xff) << 23) | ((b & 0x7f) << 16) | ((c & 0xff) << 8) | (d & 0xff);
    }

    static int getIntBE(byte[] input, int offset) {
        return ((input[offset] & 0xff) << 24)
                | ((input[offset + 1] & 0xff) << 16)
                | ((input[offset + 2] & 0xff) << 8)
                | (input[offset + 3] & 0xff);
    }

    static void putIntBE(byte[] output, int offset, int value) {
        output[offset] = (byte) (value >>> 24);
        output[offset + 1] = (byte) (value >>> 16);
        output[offset + 2] = (byte) (value >>> 8);
        output[offset + 3] = (byte) value;
    }

    static void putIntBE(int[] output, int offset, int value) {
        output[offset] = value;
    }

    static void checkRange(int[] data, int offset, int length) {
        if (data == null || offset < 0 || length < 0 || offset > data.length - length) {
            throw new GmSSLException("Invalid int range");
        }
    }

    static void checkSize(byte[] data, int size, String message) {
        if (data == null || data.length != size) {
            throw new GmSSLException(message);
        }
    }

    private static long f(int r1, int r2, int x1, int x2) {
        int w1 = r1 + x1;
        int w2 = r2 ^ x2;
        int u = l1((w1 << 16) | (w2 >>> 16));
        int v = l2((w2 << 16) | (w1 >>> 16));
        int nr1 = sboxU(u);
        int nr2 = sboxU(v);
        return ((long) nr1 << 32) | (nr2 & 0xffffffffL);
    }

    private static int sboxU(int x) {
        return S0_24[x >>> 24]
                | S1_16[(x >>> 16) & 0xff]
                | S0_8[(x >>> 8) & 0xff]
                | S1[x & 0xff];
    }

    private static int l1(int x) {
        return x ^ Integer.rotateLeft(x, 2) ^ Integer.rotateLeft(x, 10)
                ^ Integer.rotateLeft(x, 18) ^ Integer.rotateLeft(x, 24);
    }

    private static int l2(int x) {
        return x ^ Integer.rotateLeft(x, 8) ^ Integer.rotateLeft(x, 14)
                ^ Integer.rotateLeft(x, 22) ^ Integer.rotateLeft(x, 30);
    }

    private static void lfsrWithInitialisationMode(int[] lfsr, int u) {
        int v = add31(lfsr[0], rot31(lfsr[0], 8));
        v = add31(v, rot31(lfsr[4], 20));
        v = add31(v, rot31(lfsr[10], 21));
        v = add31(v, rot31(lfsr[13], 17));
        v = add31(v, rot31(lfsr[15], 15));
        v = add31(v, u);
        System.arraycopy(lfsr, 1, lfsr, 0, 15);
        lfsr[15] = v;
    }

    private static void lfsrWithWorkMode(int[] lfsr) {
        long a = lfsr[0] & 0xffffffffL;
        a += (lfsr[0] & 0xffffffffL) << 8;
        a += (lfsr[4] & 0xffffffffL) << 20;
        a += (lfsr[10] & 0xffffffffL) << 21;
        a += (lfsr[13] & 0xffffffffL) << 17;
        a += (lfsr[15] & 0xffffffffL) << 15;
        a = (a & 0x7fffffffL) + (a >>> 31);
        int v = (int) ((a & 0x7fffffffL) + (a >>> 31));
        System.arraycopy(lfsr, 1, lfsr, 0, 15);
        lfsr[15] = v;
    }

    private static int add31(int a, int b) {
        long sum = (a & 0xffffffffL) + (b & 0xffffffffL);
        return (int) ((sum & 0x7fffffffL) + (sum >>> 31));
    }

    private static int rot31(int a, int k) {
        return ((a << k) | (a >>> (31 - k))) & 0x7fffffff;
    }

    private static boolean rangesOverlap(byte[] input, int inputOffset, byte[] output, int outputOffset, int length) {
        if (input != output || inputOffset == outputOffset) {
            return false;
        }
        int inputEnd = inputOffset + length;
        int outputEnd = outputOffset + length;
        return inputOffset < outputEnd && outputOffset < inputEnd;
    }
}
