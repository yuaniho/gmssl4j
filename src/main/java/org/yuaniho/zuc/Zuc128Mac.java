package org.yuaniho.zuc;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;

public final class Zuc128Mac {
    public static final int MAC_SIZE = Zuc128Core.MAC_SIZE;
    private static final int KEYWORD_BATCH_WORDS = 1024;

    private final ZucState state = new ZucState();
    private final int[] keywordBatch = new int[KEYWORD_BATCH_WORDS];
    private final byte[] buffer = new byte[4];
    private int bufferLen;
    private int t;
    private int k0;
    private boolean finished;

    public Zuc128Mac(byte[] key, byte[] iv) {
        Zuc128Core.init(state, key, iv);
        k0 = ZucCore.generateKeyword(state);
    }

    public void update(byte[] input) {
        update(input, 0, input.length);
    }

    public void update(byte[] input, int offset, int length) {
        checkNotFinished();
        Bytes.checkRange(input, offset, length);

        if (length == 0) {
            return;
        }

        if (bufferLen > 0) {
            int fill = 4 - bufferLen;
            if (length < fill) {
                System.arraycopy(input, offset, buffer, bufferLen, length);
                bufferLen += length;
                return;
            }

            System.arraycopy(input, offset, buffer, bufferLen, fill);
            processWord(ZucCore.getIntBE(buffer, 0));
            Bytes.clear(buffer);
            bufferLen = 0;
            offset += fill;
            length -= fill;
        }

        if (length >= 4) {
            int words = length >>> 2;
            processWords(input, offset, words);
            int bytes = words << 2;
            offset += bytes;
            length -= bytes;
        }

        if (length > 0) {
            System.arraycopy(input, offset, buffer, 0, length);
            bufferLen = length;
        }
    }

    public byte[] doFinal() {
        byte[] output = new byte[MAC_SIZE];
        doFinal(output, 0);
        return output;
    }

    public int doFinal(byte[] output, int offset) {
        return doFinal(null, 0, 0, output, offset);
    }

    public byte[] doFinal(byte[] input, int offset, int nbits) {
        byte[] output = new byte[MAC_SIZE];
        doFinal(input, offset, nbits, output, 0);
        return output;
    }

    public int doFinal(byte[] input, int offset, int nbits, byte[] output, int outputOffset) {
        checkNotFinished();
        checkBits(input, offset, nbits);
        Bytes.checkRange(output, outputOffset, MAC_SIZE);

        if (nbits >= 8) {
            int nbytes = nbits / 8;
            update(input, offset, nbytes);
            offset += nbytes;
            nbits &= 7;
        }

        if (nbits > 0) {
            buffer[bufferLen] = input[offset];
        }

        if (bufferLen > 0 || nbits > 0) {
            processWord(ZucCore.getIntBE(buffer, 0), bufferLen * 8 + nbits);
        }

        t ^= k0;
        t ^= ZucCore.generateKeyword(state);
        ZucCore.putIntBE(output, outputOffset, t);
        clear();
        finished = true;
        return MAC_SIZE;
    }

    public void clear() {
        state.clear();
        Bytes.clear(keywordBatch);
        Bytes.clear(buffer);
        bufferLen = 0;
        t = 0;
        k0 = 0;
    }

    public static byte[] mac(byte[] key, byte[] iv, byte[] input) {
        return mac(key, iv, input, 0, input.length * 8);
    }

    public static byte[] mac(byte[] key, byte[] iv, byte[] input, int offset, int nbits) {
        Zuc128Mac mac = new Zuc128Mac(key, iv);
        return mac.doFinal(input, offset, nbits);
    }

    public static void mac(byte[] key, byte[] iv, byte[] input, int inputOffset,
                           int nbits, byte[] output, int outputOffset) {
        Zuc128Mac mac = new Zuc128Mac(key, iv);
        mac.doFinal(input, inputOffset, nbits, output, outputOffset);
    }

    private void processWord(int m) {
        processWord(m, 32);
    }

    private void processWord(int m, int nbits) {
        int k1 = ZucCore.generateKeyword(state);
        processWord(m, nbits, k1);
    }

    private void processWords(byte[] input, int offset, int words) {
        int tt = t;
        int kk = k0;

        while (words > 0) {
            int batch = Math.min(words, KEYWORD_BATCH_WORDS);
            ZucCore.generateKeystream(state, batch, keywordBatch, 0);

            for (int i = 0; i < batch; i++) {
                int m = ZucCore.getIntBE(input, offset);
                int k1 = keywordBatch[i];

                while (m != 0) {
                    int bit = Integer.numberOfLeadingZeros(m);
                    tt ^= bit == 0 ? kk : (kk << bit) | (k1 >>> (32 - bit));
                    m ^= Integer.highestOneBit(m);
                }

                kk = k1;
                offset += 4;
            }

            words -= batch;
        }

        t = tt;
        k0 = kk;
    }

    private void processWord(int m, int nbits, int k1) {
        if (nbits < 32) {
            m &= -1 << (32 - nbits);
        }

        while (m != 0) {
            int bit = Integer.numberOfLeadingZeros(m);
            t ^= bit == 0 ? k0 : (k0 << bit) | (k1 >>> (32 - bit));
            m ^= Integer.highestOneBit(m);
        }

        if (nbits == 32) {
            k0 = k1;
        } else if (nbits > 0) {
            k0 = (k0 << nbits) | (k1 >>> (32 - nbits));
        }
    }

    private static void checkBits(byte[] input, int offset, int nbits) {
        if (nbits < 0) {
            throw new GmSSLException("Invalid ZUC MAC bit length");
        }
        if (nbits == 0 && input == null) {
            return;
        }
        Bytes.checkRange(input, offset, (nbits + 7) / 8);
    }

    private void checkNotFinished() {
        if (finished) {
            throw new GmSSLException("ZUC MAC already finished");
        }
    }
}
