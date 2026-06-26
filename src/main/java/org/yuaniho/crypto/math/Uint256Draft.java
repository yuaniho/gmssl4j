package org.yuaniho.crypto.math;

public final class Uint256Draft {
    final Uint512Draft product = new Uint512Draft();

    final Uint256 divisor = Uint256.zero();
    final Uint256 quotient = Uint256.zero();
    final Uint256 remainder = Uint256.zero();
    final Uint256 shifted = Uint256.zero();

    public Uint256Draft clear() {
        product.clear();
        divisor.clear();
        quotient.clear();
        remainder.clear();
        shifted.clear();
        return this;
    }
}
