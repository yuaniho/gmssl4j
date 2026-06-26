package org.yuaniho.zuc;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.cipher.stream.StreamCipher;
import org.yuaniho.crypto.cipher.stream.StreamKeyGenerator;

public final class Zuc256 implements StreamCipher, StreamKeyGenerator {
    public static final int KEY_SIZE = Zuc256Core.KEY_SIZE;
    public static final int IV_SIZE = Zuc256Core.IV_SIZE;
    public static final int MAC32_SIZE = Zuc256Core.MAC32_SIZE;
    public static final int MAC64_SIZE = Zuc256Core.MAC64_SIZE;
    public static final int MAC128_SIZE = Zuc256Core.MAC128_SIZE;

    private final ZucState state = new ZucState();
    private final ZucStream stream = new ZucStream(state);
    private final byte[] key;
    private final byte[] iv;

    public Zuc256(byte[] key, byte[] iv) {
        ZucCore.checkSize(key, KEY_SIZE, "Invalid ZUC-256 key length");
        ZucCore.checkSize(iv, IV_SIZE, "Invalid ZUC-256 IV length");
        this.key = Bytes.copy(key);
        this.iv = Bytes.copy(iv);
        reset();
    }

    public int generateKeyword() {
        return stream.generateKeyword();
    }

    public byte[] generateKeystream(int nwords) {
        stream.checkWordAligned("ZUC-256 stream is not word aligned");
        byte[] output = new byte[checkedKeystreamBytes(nwords)];
        generateStreamKey(output, 0, output.length);
        return output;
    }

    public void generateKeystream(int[] output, int offset, int nwords) {
        stream.checkWordAligned("ZUC-256 stream is not word aligned");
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
        Zuc256Core.init(state, key, iv);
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
        Zuc256 zuc = new Zuc256(key, iv);
        return zuc.encrypt(input, offset, length);
    }

    public static void encrypt(byte[] key, byte[] iv, byte[] input, int inputOffset,
                               int length, byte[] output, int outputOffset) {
        Zuc256 zuc = new Zuc256(key, iv);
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

    private static int checkedKeystreamBytes(int nwords) {
        if (nwords < 0 || nwords > Integer.MAX_VALUE / 4) {
            throw new GmSSLException("Invalid ZUC-256 keystream length");
        }
        return nwords * 4;
    }

}
