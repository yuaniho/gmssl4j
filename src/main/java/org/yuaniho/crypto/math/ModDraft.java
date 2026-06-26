package org.yuaniho.crypto.math;

import java.util.Arrays;

public final class ModDraft {
    final Uint512Draft product = new Uint512Draft();
    final Uint256Draft uint = new Uint256Draft();
    final long[] montgomery = new long[Uint512.LIMB_SIZE + 1];

    final Uint256 n0 = Uint256.zero();
    final Uint256 n1 = Uint256.zero();
    final Uint256 n2 = Uint256.zero();
    final Uint256 batchInv = Uint256.zero();
    final Uint256 batchTemp = Uint256.zero();

    final Uint256 powBase = Uint256.zero();
    final Uint256 powExponent = Uint256.zero();
    final Uint256 powResult = Uint256.zero();
    final Uint256 powTemp = Uint256.zero();
    final Uint256 powTwo = Uint256.of(2, 0, 0, 0);

    public ModDraft clear() {
        product.clear();
        uint.clear();
        Arrays.fill(montgomery, 0);
        n0.clear();
        n1.clear();
        n2.clear();
        batchInv.clear();
        batchTemp.clear();
        powBase.clear();
        powExponent.clear();
        powResult.clear();
        powTemp.clear();
        powTwo.set(2, 0, 0, 0);
        return this;
    }
}
