package org.yuaniho.crypto.math;

import java.util.Arrays;

public final class Uint512Draft {
    final long[] limbs = new long[Uint512.LIMB_SIZE];
    final Uint512 value = Uint512.zero();

    public Uint512 value() {
        return value;
    }

    public long[] limbs() {
        return limbs;
    }

    public Uint512Draft clear() {
        Arrays.fill(limbs, 0);
        value.clear();
        return this;
    }

    Uint512 finish() {
        return value.set(limbs[0], limbs[1], limbs[2], limbs[3], limbs[4], limbs[5], limbs[6], limbs[7]);
    }
}
