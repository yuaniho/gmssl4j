package org.yuaniho.zuc;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;

public final class Zuc256Mac {
    public static final int MAC32_SIZE = Zuc256Core.MAC32_SIZE;
    public static final int MAC64_SIZE = Zuc256Core.MAC64_SIZE;
    public static final int MAC128_SIZE = Zuc256Core.MAC128_SIZE;
    private static final int KEYWORD_BATCH_WORDS = 1024;

    private final ZucState state = new ZucState();
    private final int[] t = new int[4];
    private final int[] k0 = new int[4];
    private final int[] keywordBatch;
    private final byte[] buffer = new byte[4];
    private final int macbits;
    private final int macWords;
    private int bufferLen;
    private boolean finished;

    public Zuc256Mac(byte[] key, byte[] iv, int macbits) {
        this.macbits = Zuc256Core.normalizeMacBits(macbits);
        this.macWords = this.macbits / 32;
        this.keywordBatch = new int[KEYWORD_BATCH_WORDS];
        Zuc256Core.initMac(state, key, iv, this.macbits);
        ZucCore.generateKeystream(state, macWords, t, 0);
        ZucCore.generateKeystream(state, macWords, k0, 0);
    }

    public int macbits() {
        return macbits;
    }

    public int macSize() {
        return macWords * 4;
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
            if (macWords == 1) {
                processWords32(input, offset, words);
            } else if (macWords == 2) {
                processWords64(input, offset, words);
            } else {
                processWords128(input, offset, words);
            }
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
        byte[] output = new byte[macSize()];
        doFinal(output, 0);
        return output;
    }

    public int doFinal(byte[] output, int offset) {
        return doFinal(null, 0, 0, output, offset);
    }

    public byte[] doFinal(byte[] input, int offset, int nbits) {
        byte[] output = new byte[macSize()];
        doFinal(input, offset, nbits, output, 0);
        return output;
    }

    public int doFinal(byte[] input, int offset, int nbits, byte[] output, int outputOffset) {
        checkNotFinished();
        checkBits(input, offset, nbits);
        Bytes.checkRange(output, outputOffset, macSize());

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

        for (int i = 0; i < macWords; i++) {
            t[i] ^= k0[i];
            ZucCore.putIntBE(output, outputOffset + i * 4, t[i]);
        }

        clear();
        finished = true;
        return macSize();
    }

    public void clear() {
        state.clear();
        Bytes.clear(t);
        Bytes.clear(k0);
        Bytes.clear(keywordBatch);
        Bytes.clear(buffer);
        bufferLen = 0;
    }

    public static byte[] mac(byte[] key, byte[] iv, int macbits, byte[] input) {
        return mac(key, iv, macbits, input, 0, input.length * 8);
    }

    public static byte[] mac(byte[] key, byte[] iv, int macbits, byte[] input, int offset, int nbits) {
        Zuc256Mac mac = new Zuc256Mac(key, iv, macbits);
        return mac.doFinal(input, offset, nbits);
    }

    public static void mac(byte[] key, byte[] iv, int macbits, byte[] input, int inputOffset,
                           int nbits, byte[] output, int outputOffset) {
        Zuc256Mac mac = new Zuc256Mac(key, iv, macbits);
        mac.doFinal(input, inputOffset, nbits, output, outputOffset);
    }

    private void processWord(int m) {
        processWord(m, 32);
    }

    private void processWord(int m, int nbits) {
        int k1 = ZucCore.generateKeyword(state);
        if (macWords == 1) {
            processWord32(m, nbits, k1);
        } else if (macWords == 2) {
            processWord64(m, nbits, k1);
        } else {
            processWord128(m, nbits, k1);
        }
    }

    private void processWords32(byte[] input, int offset, int words) {
        int t0 = t[0];
        int k00 = k0[0];

        while (words > 0) {
            int batch = Math.min(words, KEYWORD_BATCH_WORDS);
            ZucCore.generateKeystream(state, batch, keywordBatch, 0);

            for (int n = 0; n < batch; n++) {
                int m = ZucCore.getIntBE(input, offset);
                int k1 = keywordBatch[n];

                while (m != 0) {
                    int bit = Integer.numberOfLeadingZeros(m);
                    t0 ^= bit == 0 ? k00 : (k00 << bit) | (k1 >>> (32 - bit));
                    m ^= Integer.highestOneBit(m);
                }

                k00 = k1;
                offset += 4;
            }

            words -= batch;
        }

        t[0] = t0;
        k0[0] = k00;
    }

    private void processWords64(byte[] input, int offset, int words) {
        int t0 = t[0];
        int t1 = t[1];
        int k00 = k0[0];
        int k01 = k0[1];

        while (words > 0) {
            int batch = Math.min(words, KEYWORD_BATCH_WORDS);
            ZucCore.generateKeystream(state, batch, keywordBatch, 0);

            for (int n = 0; n < batch; n++) {
                int m = ZucCore.getIntBE(input, offset);
                int k1 = keywordBatch[n];

                while (m != 0) {
                    int bit = Integer.numberOfLeadingZeros(m);
                    if (bit == 0) {
                        t0 ^= k00;
                        t1 ^= k01;
                    } else {
                        int r = 32 - bit;
                        t0 ^= (k00 << bit) | (k01 >>> r);
                        t1 ^= (k01 << bit) | (k1 >>> r);
                    }
                    m ^= Integer.highestOneBit(m);
                }

                k00 = k01;
                k01 = k1;
                offset += 4;
            }

            words -= batch;
        }

        t[0] = t0;
        t[1] = t1;
        k0[0] = k00;
        k0[1] = k01;
    }

    private void processWords128(byte[] input, int offset, int words) {
        int t0 = t[0];
        int t1 = t[1];
        int t2 = t[2];
        int t3 = t[3];
        int k00 = k0[0];
        int k01 = k0[1];
        int k02 = k0[2];
        int k03 = k0[3];

        while (words > 0) {
            int batch = Math.min(words, KEYWORD_BATCH_WORDS);
            ZucCore.generateKeystream(state, batch, keywordBatch, 0);

            for (int n = 0; n < batch; n++) {
                int m = ZucCore.getIntBE(input, offset);
                int k1 = keywordBatch[n];

                while (m != 0) {
                    int bit = Integer.numberOfLeadingZeros(m);
                    if (bit == 0) {
                        t0 ^= k00;
                        t1 ^= k01;
                        t2 ^= k02;
                        t3 ^= k03;
                    } else {
                        int r = 32 - bit;
                        t0 ^= (k00 << bit) | (k01 >>> r);
                        t1 ^= (k01 << bit) | (k02 >>> r);
                        t2 ^= (k02 << bit) | (k03 >>> r);
                        t3 ^= (k03 << bit) | (k1 >>> r);
                    }
                    m ^= Integer.highestOneBit(m);
                }

                k00 = k01;
                k01 = k02;
                k02 = k03;
                k03 = k1;
                offset += 4;
            }

            words -= batch;
        }

        t[0] = t0;
        t[1] = t1;
        t[2] = t2;
        t[3] = t3;
        k0[0] = k00;
        k0[1] = k01;
        k0[2] = k02;
        k0[3] = k03;
    }

    private void processWord32(int m, int nbits, int k1) {
        int t0 = t[0];
        int k00 = k0[0];

        if (nbits < 32) {
            m &= -1 << (32 - nbits);
        }

        while (m != 0) {
            int bit = Integer.numberOfLeadingZeros(m);
            t0 ^= bit == 0 ? k00 : (k00 << bit) | (k1 >>> (32 - bit));
            m ^= Integer.highestOneBit(m);
        }

        if (nbits == 32) {
            k00 = k1;
        } else if (nbits > 0) {
            k00 = (k00 << nbits) | (k1 >>> (32 - nbits));
        }

        t[0] = t0;
        k0[0] = k00;
    }

    private void processWord64(int m, int nbits, int k1) {
        int t0 = t[0];
        int t1 = t[1];
        int k00 = k0[0];
        int k01 = k0[1];

        if (nbits < 32) {
            m &= -1 << (32 - nbits);
        }

        while (m != 0) {
            int bit = Integer.numberOfLeadingZeros(m);
            if (bit == 0) {
                t0 ^= k00;
                t1 ^= k01;
            } else {
                int r = 32 - bit;
                t0 ^= (k00 << bit) | (k01 >>> r);
                t1 ^= (k01 << bit) | (k1 >>> r);
            }
            m ^= Integer.highestOneBit(m);
        }

        if (nbits == 32) {
            k00 = k01;
            k01 = k1;
        } else if (nbits > 0) {
            int r = 32 - nbits;
            k00 = (k00 << nbits) | (k01 >>> r);
            k01 = (k01 << nbits) | (k1 >>> r);
        }

        t[0] = t0;
        t[1] = t1;
        k0[0] = k00;
        k0[1] = k01;
    }

    private void processWord128(int m, int nbits, int k1) {
        int t0 = t[0];
        int t1 = t[1];
        int t2 = t[2];
        int t3 = t[3];
        int k00 = k0[0];
        int k01 = k0[1];
        int k02 = k0[2];
        int k03 = k0[3];

        if (nbits < 32) {
            m &= -1 << (32 - nbits);
        }

        while (m != 0) {
            int bit = Integer.numberOfLeadingZeros(m);
            if (bit == 0) {
                t0 ^= k00;
                t1 ^= k01;
                t2 ^= k02;
                t3 ^= k03;
            } else {
                int r = 32 - bit;
                t0 ^= (k00 << bit) | (k01 >>> r);
                t1 ^= (k01 << bit) | (k02 >>> r);
                t2 ^= (k02 << bit) | (k03 >>> r);
                t3 ^= (k03 << bit) | (k1 >>> r);
            }
            m ^= Integer.highestOneBit(m);
        }

        if (nbits == 32) {
            k00 = k01;
            k01 = k02;
            k02 = k03;
            k03 = k1;
        } else if (nbits > 0) {
            int r = 32 - nbits;
            k00 = (k00 << nbits) | (k01 >>> r);
            k01 = (k01 << nbits) | (k02 >>> r);
            k02 = (k02 << nbits) | (k03 >>> r);
            k03 = (k03 << nbits) | (k1 >>> r);
        }

        t[0] = t0;
        t[1] = t1;
        t[2] = t2;
        t[3] = t3;
        k0[0] = k00;
        k0[1] = k01;
        k0[2] = k02;
        k0[3] = k03;
    }

    private static void checkBits(byte[] input, int offset, int nbits) {
        if (nbits < 0) {
            throw new GmSSLException("Invalid ZUC-256 MAC bit length");
        }
        if (nbits == 0 && input == null) {
            return;
        }
        Bytes.checkRange(input, offset, (nbits + 7) / 8);
    }

    private void checkNotFinished() {
        if (finished) {
            throw new GmSSLException("ZUC-256 MAC already finished");
        }
    }
}
