package org.yuaniho.crypto.ec;

import org.yuaniho.core.GmSSLException;

public final class EcPrecomputeTable {
    private final int windowSize;
    private final EcPoint[] points;

    EcPrecomputeTable(int windowSize, EcPoint[] points) {
        this.windowSize = windowSize;
        this.points = points;
    }

    public int windowSize() {
        return windowSize;
    }

    public int size() {
        return points.length;
    }

    public EcPoint point(int index) {
        if (index < 0 || index >= points.length) {
            throw new GmSSLException("EC precompute table index out of range");
        }
        return points[index].copy();
    }

    EcPoint pointRef(int index) {
        return points[index];
    }
}
