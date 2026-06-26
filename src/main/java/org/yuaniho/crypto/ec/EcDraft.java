package org.yuaniho.crypto.ec;

import org.yuaniho.crypto.math.ModDraft;
import org.yuaniho.crypto.math.Uint256;

public final class EcDraft {
    final ModDraft mod = new ModDraft();

    final Uint256 t0 = Uint256.zero();
    final Uint256 t1 = Uint256.zero();
    final Uint256 t2 = Uint256.zero();
    final Uint256 t3 = Uint256.zero();
    final Uint256 t4 = Uint256.zero();
    final Uint256 t5 = Uint256.zero();
    final Uint256 t6 = Uint256.zero();
    final Uint256 t7 = Uint256.zero();
    final Uint256 t8 = Uint256.zero();
    final Uint256 t9 = Uint256.zero();
    final Uint256 t10 = Uint256.zero();
    final Uint256 t11 = Uint256.zero();
    final Uint256 t12 = Uint256.zero();
    final Uint256 t13 = Uint256.zero();
    final Uint256 t14 = Uint256.zero();
    final Uint256 t15 = Uint256.zero();

    final EcPoint p0 = EcPoint.infinity();
    final EcPoint p1 = EcPoint.infinity();
    final EcPoint p2 = EcPoint.infinity();
    final EcPoint p3 = EcPoint.infinity();
    final EcPoint p4 = EcPoint.infinity();

    public EcDraft clear() {
        mod.clear();
        t0.clear();
        t1.clear();
        t2.clear();
        t3.clear();
        t4.clear();
        t5.clear();
        t6.clear();
        t7.clear();
        t8.clear();
        t9.clear();
        t10.clear();
        t11.clear();
        t12.clear();
        t13.clear();
        t14.clear();
        t15.clear();
        p0.clear();
        p1.clear();
        p2.clear();
        p3.clear();
        p4.clear();
        return this;
    }
}
