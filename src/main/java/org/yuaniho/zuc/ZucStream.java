package org.yuaniho.zuc;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.cipher.stream.StreamKeyGenerator;

import java.util.Arrays;

final class ZucStream implements StreamKeyGenerator {
    private final ZucState state;
    private int word;
    private int offset = 4;

    ZucStream(ZucState state) {
        if (state == null) {
            throw new GmSSLException("Invalid ZUC stream state");
        }
        this.state = state;
    }

    int update(byte[] input, int inputOffset, int length, byte[] output, int outputOffset) {
        Bytes.checkRange(input, inputOffset, length);
        Bytes.checkRange(output, outputOffset, length);

        if (length == 0) {
            return 0;
        }
        if (rangesOverlap(input, inputOffset, output, outputOffset, length)) {
            byte[] copy = Arrays.copyOfRange(input, inputOffset, inputOffset + length);
            return update(copy, 0, length, output, outputOffset);
        }

        int in = inputOffset;
        int out = outputOffset;
        int remaining = length;

        if (offset < 4) {
            int len = Math.min(4 - offset, remaining);
            xorPartial(input, in, output, out, len);
            in += len;
            out += len;
            remaining -= len;
        }

        int whole = remaining & ~3;
        if (whole > 0) {
            ZucCore.encrypt(state, input, in, whole, output, out);
            in += whole;
            out += whole;
            remaining -= whole;
            offset = 4;
        }

        if (remaining > 0) {
            nextWord();
            xorPartial(input, in, output, out, remaining);
        }

        return length;
    }

    @Override
    public void generateStreamKey(byte[] output, int outputOffset, int length) {
        Bytes.checkRange(output, outputOffset, length);

        int out = outputOffset;
        int remaining = length;

        if (offset < 4) {
            int len = Math.min(4 - offset, remaining);
            writePartial(output, out, len);
            out += len;
            remaining -= len;
        }

        while (remaining >= 4) {
            ZucCore.putIntBE(output, out, ZucCore.generateKeyword(state));
            out += 4;
            remaining -= 4;
            offset = 4;
        }

        if (remaining > 0) {
            nextWord();
            writePartial(output, out, remaining);
        }
    }

    int generateKeyword() {
        checkWordAligned("ZUC stream is not word aligned");
        return ZucCore.generateKeyword(state);
    }

    void checkWordAligned(String message) {
        if (offset != 4) {
            throw new GmSSLException(message);
        }
    }

    void resetCursor() {
        word = 0;
        offset = 4;
    }

    void clear() {
        state.clear();
        resetCursor();
    }

    private void nextWord() {
        word = ZucCore.generateKeyword(state);
        offset = 0;
    }

    private void xorPartial(byte[] input, int inputOffset, byte[] output, int outputOffset, int length) {
        for (int i = 0; i < length; i++) {
            output[outputOffset + i] = (byte) (input[inputOffset + i] ^ (word >>> (24 - offset * 8)));
            offset++;
        }
    }

    private void writePartial(byte[] output, int outputOffset, int length) {
        for (int i = 0; i < length; i++) {
            output[outputOffset + i] = (byte) (word >>> (24 - offset * 8));
            offset++;
        }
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
