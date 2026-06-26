package org.yuaniho.sm9.math;

import org.yuaniho.crypto.math.Uint256;

import java.math.BigInteger;
import java.util.Arrays;

final class Fp12PowDraft {
    private static final int WINDOW_BITS = 4;
    private static final int WINDOW_SIZE = 1 << WINDOW_BITS;

    private final Fp12[] table = new Fp12[WINDOW_SIZE];

    Fp12PowDraft() {
        table[0] = Fp12.ONE;
    }

    Fp12 pow(Fp12 base, BigInteger exponent) {
        if (exponent.signum() == 0) {
            return Fp12.ONE;
        }
        precompute(base);
        Fp12 result = Fp12.ONE;
        int bits = exponent.bitLength();
        int windows = (bits + WINDOW_BITS - 1) / WINDOW_BITS;
        boolean started = false;
        for (int i = windows - 1; i >= 0; i--) {
            if (started) {
                for (int j = 0; j < WINDOW_BITS; j++) {
                    result = result.square();
                }
            }
            int value = windowValue(exponent, i * WINDOW_BITS, bits);
            if (value != 0) {
                result = result.multiply(table[value]);
                started = true;
            }
        }
        clear();
        return result;
    }

    Fp12 pow(Fp12 base, Uint256 exponent) {
        if (exponent.isZero()) {
            return Fp12.ONE;
        }
        precompute(base);
        Fp12 result = Fp12.ONE;
        int bits = exponent.bitLength();
        int windows = (bits + WINDOW_BITS - 1) / WINDOW_BITS;
        boolean started = false;
        for (int i = windows - 1; i >= 0; i--) {
            if (started) {
                for (int j = 0; j < WINDOW_BITS; j++) {
                    result = result.square();
                }
            }
            int value = windowValue(exponent, i * WINDOW_BITS, bits);
            if (value != 0) {
                result = result.multiply(table[value]);
                started = true;
            }
        }
        clear();
        return result;
    }

    private void precompute(Fp12 base) {
        table[1] = base;
        for (int i = 2; i < table.length; i++) {
            table[i] = table[i - 1].multiply(base);
        }
    }

    private void clear() {
        Arrays.fill(table, 1, table.length, null);
    }

    private static int windowValue(BigInteger exponent, int offset, int bits) {
        int value = 0;
        int limit = Math.min(WINDOW_BITS, bits - offset);
        for (int i = 0; i < limit; i++) {
            if (exponent.testBit(offset + i)) {
                value |= 1 << i;
            }
        }
        return value;
    }

    private static int windowValue(Uint256 exponent, int offset, int bits) {
        int value = 0;
        int limit = Math.min(WINDOW_BITS, bits - offset);
        for (int i = 0; i < limit; i++) {
            if (exponent.testBit(offset + i)) {
                value |= 1 << i;
            }
        }
        return value;
    }
}
