package org.yuaniho.sm3;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.digest.Digest;
import org.yuaniho.crypto.digest.DigestMeta;


/**
 * SM3 digest implementation.
 */
public final class Sm3Digest implements Digest {
    private static final DigestMeta SM3_META = Sm3DigestMeta.SM3_META;
    public static final int DIGEST_SIZE = SM3_META.digestSize();
    public static final int BLOCK_SIZE = SM3_META.blockSize();

    private static final int[] IV = {
            0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
            0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
    };

    private static final int T_00_15 = 0x79cc4519;
    private static final int T_16_63 = 0x7a879d8a;
    private static final int[] T = new int[64];

    static {
        for (int i = 0; i < 16; i++) {
            T[i] = Integer.rotateLeft(T_00_15, i);
        }
        for (int i = 16; i < 64; i++) {
            T[i] = Integer.rotateLeft(T_16_63, i);
        }
    }

    private final int[] state = new int[8];
    private final int[] w = new int[68];
    private final byte[] buffer = new byte[BLOCK_SIZE];
    private long byteCount;
    private int bufferLen;

    public Sm3Digest() {
        reset();
    }

    private Sm3Digest(Sm3Digest other) {
        copyStateFrom(other);
    }

    public void update(byte input) {
        byteCount++;
        buffer[bufferLen++] = input;
        if (bufferLen == BLOCK_SIZE) {
            compress(buffer, 0);
            bufferLen = 0;
        }
    }

    @Override
    public DigestMeta meta() {
        return SM3_META;
    }

    @Override
    public void update(byte[] input, int offset, int length) {
        Bytes.checkRange(input, offset, length);
        if (length == 0) {
            return;
        }

        byteCount += length;

        if (bufferLen > 0) {
            int fill = Math.min(length, BLOCK_SIZE - bufferLen);
            System.arraycopy(input, offset, buffer, bufferLen, fill);
            bufferLen += fill;
            offset += fill;
            length -= fill;

            if (bufferLen == BLOCK_SIZE) {
                compress(buffer, 0);
                bufferLen = 0;
            }
        }

        while (length >= BLOCK_SIZE) {
            compress(input, offset);
            offset += BLOCK_SIZE;
            length -= BLOCK_SIZE;
        }

        if (length > 0) {
            System.arraycopy(input, offset, buffer, 0, length);
            bufferLen = length;
        }
    }

    @Override
    public int doFinal(byte[] output, int offset) {
        Bytes.checkRange(output, offset, DIGEST_SIZE);

        long bitLength = byteCount << 3;
        buffer[bufferLen++] = (byte) 0x80;

        if (bufferLen > 56) {
            while (bufferLen < BLOCK_SIZE) {
                buffer[bufferLen++] = 0;
            }
            compress(buffer, 0);
            bufferLen = 0;
        }

        while (bufferLen < 56) {
            buffer[bufferLen++] = 0;
        }
        putUint64BE(buffer, 56, bitLength);
        compress(buffer, 0);

        for (int i = 0; i < state.length; i++) {
            putUint32BE(output, offset + i * 4, state[i]);
        }

        reset();
        return DIGEST_SIZE;
    }

    @Override
    public void reset() {
        System.arraycopy(IV, 0, state, 0, IV.length);
        Bytes.clear(buffer);
        byteCount = 0;
        bufferLen = 0;
    }

    @Override
    public Digest copy() {
        return new Sm3Digest(this);
    }

    @Override
    public boolean canCopyStateFrom(Digest source) {
        return source instanceof Sm3Digest;
    }

    @Override
    public void copyStateFrom(Digest source) {
        if (!(source instanceof Sm3Digest other)) {
            throw new GmSSLException("Invalid SM3 digest state source");
        }

        System.arraycopy(other.state, 0, state, 0, state.length);
        System.arraycopy(other.buffer, 0, buffer, 0, buffer.length);
        byteCount = other.byteCount;
        bufferLen = other.bufferLen;
    }

    private void compress(byte[] input, int offset) {
        int[] w = this.w;

        for (int i = 0; i < 16; i++) {
            w[i] = getUint32BE(input, offset + i * 4);
        }
        for (int i = 16; i < 68; i++) {
            w[i] = p1(w[i - 16] ^ w[i - 9] ^ Integer.rotateLeft(w[i - 3], 15))
                    ^ Integer.rotateLeft(w[i - 13], 7)
                    ^ w[i - 6];
        }

        int a = state[0];
        int b = state[1];
        int c = state[2];
        int d = state[3];
        int e = state[4];
        int f = state[5];
        int g = state[6];
        int h = state[7];

        for (int j = 0; j < 16; j++) {
            int a12 = Integer.rotateLeft(a, 12);
            int ss1 = Integer.rotateLeft(a12 + e + T[j], 7);
            int ss2 = ss1 ^ a12;
            int wj = w[j];
            int tt1 = (a ^ b ^ c) + d + ss2 + (wj ^ w[j + 4]);
            int tt2 = (e ^ f ^ g) + h + ss1 + wj;

            d = c;
            c = Integer.rotateLeft(b, 9);
            b = a;
            a = tt1;
            h = g;
            g = Integer.rotateLeft(f, 19);
            f = e;
            e = p0(tt2);
        }

        for (int j = 16; j < 64; j++) {
            int a12 = Integer.rotateLeft(a, 12);
            int ss1 = Integer.rotateLeft(a12 + e + T[j], 7);
            int ss2 = ss1 ^ a12;
            int wj = w[j];
            int tt1 = ((a & b) | (a & c) | (b & c)) + d + ss2 + (wj ^ w[j + 4]);
            int tt2 = ((e & f) | (~e & g)) + h + ss1 + wj;

            d = c;
            c = Integer.rotateLeft(b, 9);
            b = a;
            a = tt1;
            h = g;
            g = Integer.rotateLeft(f, 19);
            f = e;
            e = p0(tt2);
        }

        state[0] ^= a;
        state[1] ^= b;
        state[2] ^= c;
        state[3] ^= d;
        state[4] ^= e;
        state[5] ^= f;
        state[6] ^= g;
        state[7] ^= h;
    }

    private static int p0(int x) {
        return x ^ Integer.rotateLeft(x, 9) ^ Integer.rotateLeft(x, 17);
    }

    private static int p1(int x) {
        return x ^ Integer.rotateLeft(x, 15) ^ Integer.rotateLeft(x, 23);
    }

    private static int getUint32BE(byte[] b, int off) {
        return ((b[off] & 0xff) << 24)
                | ((b[off + 1] & 0xff) << 16)
                | ((b[off + 2] & 0xff) << 8)
                | (b[off + 3] & 0xff);
    }

    private static void putUint32BE(byte[] b, int off, int v) {
        b[off] = (byte) (v >>> 24);
        b[off + 1] = (byte) (v >>> 16);
        b[off + 2] = (byte) (v >>> 8);
        b[off + 3] = (byte) v;
    }

    private static void putUint64BE(byte[] b, int off, long v) {
        putUint32BE(b, off, (int) (v >>> 32));
        putUint32BE(b, off + 4, (int) v);
    }
}
