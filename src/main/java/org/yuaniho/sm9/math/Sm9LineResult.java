package org.yuaniho.sm9.math;

final class Sm9LineResult {
    G2Point point;
    Fp2 l0;
    Fp2 l1;
    Fp2 l2;

    void set(G2Point point, Fp2 l0, Fp2 l1, Fp2 l2) {
        this.point = point;
        this.l0 = l0;
        this.l1 = l1;
        this.l2 = l2;
    }
}
