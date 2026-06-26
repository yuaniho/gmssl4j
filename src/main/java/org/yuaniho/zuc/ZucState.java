package org.yuaniho.zuc;

import org.yuaniho.core.Bytes;

final class ZucState {
    final int[] lfsr = new int[16];
    int r1;
    int r2;

    void clear() {
        Bytes.clear(lfsr);
        r1 = 0;
        r2 = 0;
    }
}
