package org.yuaniho.sm2.cipher;

import org.yuaniho.core.ByteSlice;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.ec.EcPoint;

final class Sm2CiphertextView {
    private final EcCurve curve;
    private final EcPoint c1;
    private final ByteSlice c2;
    private final ByteSlice c3;

    Sm2CiphertextView(EcCurve curve, EcPoint c1, ByteSlice c2, ByteSlice c3) {
        this.curve = curve;
        this.c1 = c1;
        this.c2 = c2;
        this.c3 = c3;
    }

    EcCurve curve() {
        return curve;
    }

    EcPoint c1() {
        return c1;
    }

    ByteSlice c2() {
        return c2;
    }

    ByteSlice c3() {
        return c3;
    }

    Sm2Ciphertext toCiphertext() {
        return Sm2Ciphertext.trusted(curve, c1, c2.copy(), c3.copy());
    }
}
