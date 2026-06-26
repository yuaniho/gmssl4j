package org.yuaniho.zuc;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.cipher.stream.StreamCipher;
import org.yuaniho.crypto.cipher.stream.StreamKeyGenerator;

import java.util.Arrays;

public final class Zuc128 implements StreamCipher, StreamKeyGenerator {
    public static final int KEY_SIZE = Zuc128Core.KEY_SIZE;
    public static final int IV_SIZE = Zuc128Core.IV_SIZE;
    public static final int MAC_SIZE = Zuc128Core.MAC_SIZE;

    private final ZucState state = new ZucState();
    private final ZucStream stream = new ZucStream(state);
    private final byte[] key;
    private final byte[] iv;

    public Zuc128(byte[] key, byte[] iv) {
        ZucCore.checkSize(key, KEY_SIZE, "Invalid ZUC-128 key length");
        ZucCore.checkSize(iv, IV_SIZE, "Invalid ZUC-128 IV length");
        this.key = Bytes.copy(key);
        this.iv = Bytes.copy(iv);
        reset();
    }

    public int generateKeyword() {
        return stream.generateKeyword();
    }

    public byte[] generateKeystream(int nwords) {
        stream.checkWordAligned("ZUC stream is not word aligned");
        byte[] output = new byte[checkedKeystreamBytes(nwords)];
        generateStreamKey(output, 0, output.length);
        return output;
    }

    public void generateKeystream(int[] output, int offset, int nwords) {
        stream.checkWordAligned("ZUC stream is not word aligned");
        ZucCore.generateKeystream(state, nwords, output, offset);
    }

    @Override
    public void generateStreamKey(byte[] output, int offset, int length) {
        stream.generateStreamKey(output, offset, length);
    }

    public byte[] encrypt(byte[] input) {
        return encrypt(input, 0, input.length);
    }

    public byte[] encrypt(byte[] input, int offset, int length) {
        Bytes.checkRange(input, offset, length);
        byte[] output = new byte[length];
        encrypt(input, offset, length, output, 0);
        return output;
    }

    public void encrypt(byte[] input, int inputOffset, int length, byte[] output, int outputOffset) {
        update(input, inputOffset, length, output, outputOffset);
    }

    public byte[] decrypt(byte[] input) {
        return encrypt(input);
    }

    public byte[] decrypt(byte[] input, int offset, int length) {
        return encrypt(input, offset, length);
    }

    public void decrypt(byte[] input, int inputOffset, int length, byte[] output, int outputOffset) {
        encrypt(input, inputOffset, length, output, outputOffset);
    }

    @Override
    public int update(byte[] input, int inputOffset, int length, byte[] output, int outputOffset) {
        return stream.update(input, inputOffset, length, output, outputOffset);
    }

    @Override
    public void reset() {
        Zuc128Core.init(state, key, iv);
        stream.resetCursor();
    }

    @Override
    public void clear() {
        stream.clear();
        Bytes.clear(key);
        Bytes.clear(iv);
    }

    public static byte[] encrypt(byte[] key, byte[] iv, byte[] input) {
        return encrypt(key, iv, input, 0, input.length);
    }

    public static byte[] encrypt(byte[] key, byte[] iv, byte[] input, int offset, int length) {
        Zuc128 zuc = new Zuc128(key, iv);
        return zuc.encrypt(input, offset, length);
    }

    public static void encrypt(byte[] key, byte[] iv, byte[] input, int inputOffset,
                               int length, byte[] output, int outputOffset) {
        Zuc128 zuc = new Zuc128(key, iv);
        zuc.encrypt(input, inputOffset, length, output, outputOffset);
    }

    public static byte[] decrypt(byte[] key, byte[] iv, byte[] input) {
        return encrypt(key, iv, input);
    }

    public static byte[] decrypt(byte[] key, byte[] iv, byte[] input, int offset, int length) {
        return encrypt(key, iv, input, offset, length);
    }

    public static void decrypt(byte[] key, byte[] iv, byte[] input, int inputOffset,
                               int length, byte[] output, int outputOffset) {
        encrypt(key, iv, input, inputOffset, length, output, outputOffset);
    }

    public static int[] eeaEncrypt(int[] input, int nbits, byte[] key, int count, int bearer, int direction) {
        if (nbits < 0) {
            throw new GmSSLException("Invalid ZUC EEA bit length");
        }

        int nwords = (nbits + 31) / 32;
        int[] output = new int[nwords];
        eeaEncrypt(input, 0, output, 0, nbits, key, count, bearer, direction);
        return output;
    }

    public static void eeaEncrypt(int[] input, int inputOffset, int[] output, int outputOffset,
                                  int nbits, byte[] key, int count, int bearer, int direction) {
        if (nbits < 0) {
            throw new GmSSLException("Invalid ZUC EEA bit length");
        }

        int nwords = (nbits + 31) / 32;
        ZucCore.checkRange(input, inputOffset, nwords);
        ZucCore.checkRange(output, outputOffset, nwords);
        if (rangesOverlap(input, inputOffset, output, outputOffset, nwords)) {
            input = Arrays.copyOfRange(input, inputOffset, inputOffset + nwords);
            inputOffset = 0;
        }

        ZucState state = new ZucState();
        Zuc128Core.setEeaKey(state, key, count, bearer, direction);
        ZucCore.generateKeystream(state, nwords, output, outputOffset);
        for (int i = 0; i < nwords; i++) {
            output[outputOffset + i] ^= input[inputOffset + i];
        }
        if (nwords > 0 && (nbits & 31) != 0) {
            output[outputOffset + nwords - 1] &= 0xffffffff << (32 - (nbits & 31));
        }
    }

    public static int eiaGenerateMac(byte[] data, int nbits, byte[] key, int count, int bearer, int direction) {
        Bytes.checkRange(data, 0, bitBytes(nbits));
        byte[] iv = Zuc128Core.eiaIv(count, bearer, direction);
        byte[] mac = Zuc128Mac.mac(key, iv, data, 0, nbits);
        return ZucCore.getIntBE(mac, 0);
    }

    public static int eiaGenerateMac(int[] data, int nbits, byte[] key, int count, int bearer, int direction) {
        if (nbits < 0) {
            throw new GmSSLException("Invalid ZUC EIA bit length");
        }

        int nbytes = bitBytes(nbits);
        int nwords = (nbytes + 3) / 4;
        ZucCore.checkRange(data, 0, nwords);

        byte[] buffer = new byte[nwords * 4];
        for (int i = 0; i < nwords; i++) {
            ZucCore.putIntBE(buffer, i * 4, data[i]);
        }
        return eiaGenerateMac(buffer, nbits, key, count, bearer, direction);
    }

    private static int bitBytes(int nbits) {
        if (nbits < 0) {
            throw new GmSSLException("Invalid ZUC bit length");
        }
        return (nbits + 7) / 8;
    }

    private static int checkedKeystreamBytes(int nwords) {
        if (nwords < 0 || nwords > Integer.MAX_VALUE / 4) {
            throw new GmSSLException("Invalid ZUC keystream length");
        }
        return nwords * 4;
    }

    private static boolean rangesOverlap(int[] input, int inputOffset, int[] output, int outputOffset, int length) {
        if (input != output || inputOffset == outputOffset) {
            return input == output && inputOffset == outputOffset && length > 0;
        }
        int inputEnd = inputOffset + length;
        int outputEnd = outputOffset + length;
        return inputOffset < outputEnd && outputOffset < inputEnd;
    }

}
