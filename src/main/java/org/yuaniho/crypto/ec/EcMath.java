package org.yuaniho.crypto.ec;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.math.PrimeMod;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.crypto.time.LIConstantTime;

public final class EcMath {
    private EcMath() {}

    public static boolean isOnCurve(EcCurve curve, EcPoint point, EcDraft workspace) {
        checkCurve(curve);
        checkPoint(point);
        checkWorkspace(workspace);

        if (point.isInfinity()) {
            return true;
        }

        EcPoint p = workspace.p0.set(point);
        toAffine(curve, p, workspace);

        PrimeMod f = curve.field;
        Uint256 yy = f.square(p.y(), workspace.t0, workspace.mod);
        Uint256 xx = f.square(p.x(), workspace.t1, workspace.mod);
        Uint256 rhs = f.multiply(xx, p.x(), workspace.t2, workspace.mod);
        Uint256 ax = f.multiply(curve.a, p.x(), workspace.t3, workspace.mod);
        f.add(rhs, ax, workspace.mod);
        f.add(rhs, curve.b, workspace.mod);

        return yy.equals(rhs);
    }

    public static EcPoint toAffine(EcCurve curve, EcPoint point, EcDraft workspace) {
        checkCurve(curve);
        checkPoint(point);
        checkWorkspace(workspace);

        if (point.isInfinity() || point.z().equals(Uint256.one())) {
            return point;
        }

        PrimeMod f = curve.field;
        Uint256 zInv = f.inverse(point.z(), workspace.t0, workspace.mod);
        Uint256 z2 = f.square(zInv, workspace.t1, workspace.mod);
        Uint256 z3 = f.multiply(z2, zInv, workspace.t2, workspace.mod);
        Uint256 x = f.multiply(point.x(), z2, workspace.t3, workspace.mod);
        Uint256 y = f.multiply(point.y(), z3, workspace.t4, workspace.mod);

        return point.setAffine(x, y);
    }

    public static void normalizeAll(EcCurve curve, EcPoint[] points, EcDraft workspace) {
        if (points == null) {
            throw new GmSSLException("Null EC point array");
        }
        normalizeAll(curve, points, 0, points.length, workspace);
    }

    public static void normalizeAll(EcCurve curve, EcPoint[] points, int offset, int length, EcDraft workspace) {
        checkCurve(curve);
        checkWorkspace(workspace);
        checkPointArray(points, offset, length);
        if (length == 0) {
            return;
        }

        int count = 0;
        int[] indexes = new int[length];
        Uint256[] zValues = new Uint256[length];
        Uint256[] zInvs = new Uint256[length];
        for (int i = 0; i < length; i++) {
            EcPoint point = points[offset + i];
            checkPoint(point);
            if (!point.isInfinity() && !point.isAffine()) {
                indexes[count] = offset + i;
                zValues[count] = point.z().copy();
                count++;
            }
        }
        if (count == 0) {
            return;
        }

        curve.field.batchInverse(zValues, 0, count, zInvs, 0, workspace.mod);
        PrimeMod f = curve.field;
        for (int i = 0; i < count; i++) {
            EcPoint point = points[indexes[i]];
            Uint256 zInv = zInvs[i];
            Uint256 z2 = f.square(zInv, workspace.t0, workspace.mod);
            Uint256 z3 = f.multiply(z2, zInv, workspace.t1, workspace.mod);
            Uint256 x = f.multiply(point.x(), z2, workspace.t2, workspace.mod);
            Uint256 y = f.multiply(point.y(), z3, workspace.t3, workspace.mod);
            point.setAffine(x, y);
        }
    }

    public static EcPoint doublePoint(EcCurve curve, EcPoint point, EcPoint out, EcDraft workspace) {
        checkCurve(curve);
        checkPoint(point);
        checkPoint(out);
        checkWorkspace(workspace);

        EcPoint p = workspace.p0.set(point);
        if (p.isInfinity() || p.y().isZero()) {
            return out.setInfinity();
        }

        PrimeMod f = curve.field;
        Uint256 x1 = p.x();
        Uint256 y1 = p.y();
        Uint256 z1 = p.z();

        Uint256 xx = f.square(x1, workspace.t0, workspace.mod);
        Uint256 yy = f.square(y1, workspace.t1, workspace.mod);
        Uint256 yyyy = f.square(yy, workspace.t2, workspace.mod);
        Uint256 zz = f.square(z1, workspace.t3, workspace.mod);

        Uint256 s = workspace.t4.set(x1);
        f.add(s, yy, workspace.mod);
        f.square(s, s, workspace.mod);
        f.subtract(s, xx, workspace.mod);
        f.subtract(s, yyyy, workspace.mod);
        f.add(s, s, workspace.mod);

        Uint256 zz2 = f.square(zz, workspace.t5, workspace.mod);
        Uint256 m = f.multiply(curve.a, zz2, workspace.t6, workspace.mod);
        Uint256 threeXx = workspace.t7.set(xx);
        f.add(threeXx, xx, workspace.mod);
        f.add(threeXx, xx, workspace.mod);
        f.add(m, threeXx, workspace.mod);

        Uint256 t = f.square(m, workspace.t8, workspace.mod);
        f.subtract(t, s, workspace.mod);
        f.subtract(t, s, workspace.mod);

        Uint256 y3 = workspace.t9.set(s);
        f.subtract(y3, t, workspace.mod);
        f.multiply(m, y3, y3, workspace.mod);

        Uint256 eightYyyy = workspace.t10.set(yyyy);
        f.add(eightYyyy, eightYyyy, workspace.mod);
        f.add(eightYyyy, eightYyyy, workspace.mod);
        f.add(eightYyyy, eightYyyy, workspace.mod);
        f.subtract(y3, eightYyyy, workspace.mod);

        Uint256 z3 = workspace.t11.set(y1);
        f.add(z3, z1, workspace.mod);
        f.square(z3, z3, workspace.mod);
        f.subtract(z3, yy, workspace.mod);
        f.subtract(z3, zz, workspace.mod);

        return out.setJacobian(t, y3, z3);
    }

    public static EcPoint add(EcCurve curve, EcPoint left, EcPoint right, EcPoint out, EcDraft workspace) {
        checkCurve(curve);
        checkPoint(left);
        checkPoint(right);
        checkPoint(out);
        checkWorkspace(workspace);

        if (left.isInfinity()) {
            return out.set(right);
        }
        if (right.isInfinity()) {
            return out.set(left);
        }

        EcPoint p = workspace.p0.set(left);
        EcPoint q = workspace.p1.set(right);
        PrimeMod f = curve.field;

        Uint256 z1z1 = f.square(p.z(), workspace.t0, workspace.mod);
        Uint256 z2z2 = f.square(q.z(), workspace.t1, workspace.mod);
        Uint256 u1 = f.multiply(p.x(), z2z2, workspace.t2, workspace.mod);
        Uint256 u2 = f.multiply(q.x(), z1z1, workspace.t3, workspace.mod);
        Uint256 s1 = f.multiply(p.y(), q.z(), workspace.t4, workspace.mod);
        f.multiply(s1, z2z2, s1, workspace.mod);
        Uint256 s2 = f.multiply(q.y(), p.z(), workspace.t5, workspace.mod);
        f.multiply(s2, z1z1, s2, workspace.mod);

        Uint256 h = workspace.t6.set(u2);
        f.subtract(h, u1, workspace.mod);
        Uint256 r = workspace.t7.set(s2);
        f.subtract(r, s1, workspace.mod);

        if (h.isZero()) {
            if (r.isZero()) {
                return doublePoint(curve, p, out, workspace);
            }
            return out.setInfinity();
        }

        f.add(r, r, workspace.mod);
        Uint256 i = workspace.t8.set(h);
        f.add(i, i, workspace.mod);
        f.square(i, i, workspace.mod);
        Uint256 j = f.multiply(h, i, workspace.t9, workspace.mod);
        Uint256 v = f.multiply(u1, i, workspace.t10, workspace.mod);

        Uint256 x3 = f.square(r, workspace.t11, workspace.mod);
        f.subtract(x3, j, workspace.mod);
        f.subtract(x3, v, workspace.mod);
        f.subtract(x3, v, workspace.mod);

        Uint256 y3 = workspace.t12.set(v);
        f.subtract(y3, x3, workspace.mod);
        f.multiply(r, y3, y3, workspace.mod);
        Uint256 s1j2 = f.multiply(s1, j, workspace.t13, workspace.mod);
        f.add(s1j2, s1j2, workspace.mod);
        f.subtract(y3, s1j2, workspace.mod);

        Uint256 z3 = workspace.t14.set(p.z());
        f.add(z3, q.z(), workspace.mod);
        f.square(z3, z3, workspace.mod);
        f.subtract(z3, z1z1, workspace.mod);
        f.subtract(z3, z2z2, workspace.mod);
        f.multiply(z3, h, z3, workspace.mod);

        return out.setJacobian(x3, y3, z3);
    }

    public static EcPoint addAffine(EcCurve curve, EcPoint left, EcPoint right, EcPoint out, EcDraft workspace) {
        checkCurve(curve);
        checkPoint(left);
        checkPoint(right);
        checkPoint(out);
        checkWorkspace(workspace);

        if (!right.isAffine()) {
            return add(curve, left, right, out, workspace);
        }
        if (left.isInfinity()) {
            return out.set(right);
        }
        if (right.isInfinity()) {
            return out.set(left);
        }

        EcPoint p = workspace.p0.set(left);
        EcPoint q = workspace.p1.set(right);
        PrimeMod f = curve.field;

        Uint256 z1z1 = f.square(p.z(), workspace.t0, workspace.mod);
        Uint256 u2 = f.multiply(q.x(), z1z1, workspace.t1, workspace.mod);
        Uint256 s2 = f.multiply(q.y(), p.z(), workspace.t2, workspace.mod);
        f.multiply(s2, z1z1, s2, workspace.mod);

        Uint256 h = workspace.t3.set(u2);
        f.subtract(h, p.x(), workspace.mod);
        Uint256 r = workspace.t4.set(s2);
        f.subtract(r, p.y(), workspace.mod);

        if (h.isZero()) {
            if (r.isZero()) {
                return doublePoint(curve, p, out, workspace);
            }
            return out.setInfinity();
        }

        f.add(r, r, workspace.mod);
        Uint256 i = workspace.t5.set(h);
        f.add(i, i, workspace.mod);
        f.square(i, i, workspace.mod);
        Uint256 j = f.multiply(h, i, workspace.t6, workspace.mod);
        Uint256 v = f.multiply(p.x(), i, workspace.t7, workspace.mod);

        Uint256 x3 = f.square(r, workspace.t8, workspace.mod);
        f.subtract(x3, j, workspace.mod);
        f.subtract(x3, v, workspace.mod);
        f.subtract(x3, v, workspace.mod);

        Uint256 y3 = workspace.t9.set(v);
        f.subtract(y3, x3, workspace.mod);
        f.multiply(r, y3, y3, workspace.mod);
        Uint256 y1j2 = f.multiply(p.y(), j, workspace.t10, workspace.mod);
        f.add(y1j2, y1j2, workspace.mod);
        f.subtract(y3, y1j2, workspace.mod);

        Uint256 z3 = workspace.t11.set(p.z());
        f.add(z3, z3, workspace.mod);
        f.multiply(z3, h, z3, workspace.mod);

        return out.setJacobian(x3, y3, z3);
    }

    public static EcPoint scalarMultiply(EcCurve curve, EcPoint point, Uint256 scalar, EcPoint out, EcDraft workspace) {
        checkCurve(curve);
        checkPoint(point);
        checkScalar(scalar);
        checkPoint(out);
        checkWorkspace(workspace);

        EcPoint base = workspace.p2.set(point);
        EcPoint result = out.setInfinity();
        boolean baseAffine = base.isAffine();

        int bits = scalar.bitLength();
        for (int i = bits - 1; i >= 0; i--) {
            doublePoint(curve, result, result, workspace);

            if (scalar.testBit(i)) {
                if (baseAffine) {
                    addAffine(curve, result, base, result, workspace);
                } else {
                    add(curve, result, base, result, workspace);
                }
            }
        }

        return result;
    }

    public static EcPrecomputeTable precompute(EcCurve curve, EcPoint point, int windowSize, EcDraft workspace) {
        checkCurve(curve);
        checkPoint(point);
        checkWorkspace(workspace);
        if (windowSize < 2 || windowSize > 8) {
            throw new GmSSLException("Invalid EC window size");
        }

        int size = 1 << windowSize;
        EcPoint[] table = new EcPoint[size];
        table[0] = EcPoint.infinity();
        table[1] = point.copy();
        for (int i = 2; i < size; i++) {
            table[i] = EcPoint.infinity();
            add(curve, table[i - 1], point, table[i], workspace);
        }
        normalizeAll(curve, table, workspace);
        return new EcPrecomputeTable(windowSize, table);
    }

    public static EcPoint fixedWindowMultiply(EcCurve curve, EcPoint point, Uint256 scalar, EcPoint out, EcDraft workspace) {
        return fixedWindowMultiply(curve, precompute(curve, point, 4, workspace), scalar, out, workspace);
    }

    public static EcPoint fixedWindowMultiply(EcCurve curve, EcPrecomputeTable table, Uint256 scalar, EcPoint out, EcDraft workspace) {
        checkCurve(curve);
        checkScalar(scalar);
        checkPoint(out);
        checkWorkspace(workspace);
        if (table == null) {
            throw new GmSSLException("Null EC precompute table");
        }

        EcPoint selected = out == workspace.p3 ? workspace.p4 : workspace.p3;
        return fixedWindowMultiply(curve, table, scalar, out, selected, workspace);
    }

    private static EcPoint fixedWindowMultiply(EcCurve curve, EcPrecomputeTable table, Uint256 scalar, EcPoint out,
                                               EcPoint selected, EcDraft workspace) {
        checkPoint(selected);
        if (selected == out) {
            throw new GmSSLException("Invalid EC fixed window draft");
        }

        out.setInfinity();
        int window = table.windowSize();
        int windows = (Uint256.BIT_SIZE + window - 1) / window;
        for (int w = windows - 1; w >= 0; w--) {
            for (int i = 0; i < window; i++) {
                doublePoint(curve, out, out, workspace);
            }
            int digit = scalarWindow(scalar, w * window, window);
            selectFromTable(table, digit, selected);
            addAffine(curve, out, selected, out, workspace);
        }
        return out;
    }

    public static EcPoint doubleScalarMultiply(EcCurve curve, Uint256 gScalar, EcPoint point, Uint256 pointScalar,
                                               EcPoint out, EcDraft workspace) {
        checkCurve(curve);
        checkScalar(gScalar);
        checkPoint(point);
        checkScalar(pointScalar);
        checkPoint(out);
        checkWorkspace(workspace);

        EcPoint left = workspace.p3;
        EcPoint right = workspace.p4;
        fixedWindowMultiply(curve, curve.generator(), gScalar, left, workspace);
        scalarMultiply(curve, point, pointScalar, right, workspace);
        return add(curve, left, right, out, workspace);
    }

    public static EcPoint doubleScalarMultiply(EcCurve curve, EcPrecomputeTable gTable, Uint256 gScalar,
                                               EcPrecomputeTable pointTable, Uint256 pointScalar,
                                               EcPoint out, EcDraft workspace) {
        checkCurve(curve);
        checkScalar(gScalar);
        checkScalar(pointScalar);
        checkPoint(out);
        checkWorkspace(workspace);
        if (gTable == null || pointTable == null) {
            throw new GmSSLException("Null EC precompute table");
        }

        EcPoint left = workspace.p3;
        EcPoint right = workspace.p4;
        EcPoint selected = workspace.p2;
        fixedWindowMultiply(curve, gTable, gScalar, left, selected, workspace);
        fixedWindowMultiply(curve, pointTable, pointScalar, right, selected, workspace);
        return add(curve, left, right, out, workspace);
    }

    public static EcPoint generatorMultiply(EcCurve curve, Uint256 scalar, EcPoint out, EcDraft workspace) {
        checkCurve(curve);
        return fixedWindowMultiply(curve, curve.generator(), scalar, out, workspace);
    }

    public static EcPoint select(int mask, EcPoint a, EcPoint b, EcPoint out) {
        checkPoint(a);
        checkPoint(b);
        checkPoint(out);

        LIConstantTime.select(mask, a.x(), b.x(), out.x());
        LIConstantTime.select(mask, a.y(), b.y(), out.y());
        LIConstantTime.select(mask, a.z(), b.z(), out.z());
        return out.refreshInfinity();
    }

    public static void swap(int mask, EcPoint a, EcPoint b) {
        checkPoint(a);
        checkPoint(b);

        LIConstantTime.swap(mask, a.x(), b.x());
        LIConstantTime.swap(mask, a.y(), b.y());
        LIConstantTime.swap(mask, a.z(), b.z());
        a.refreshInfinity();
        b.refreshInfinity();
    }

    public static boolean isValidPublicPoint(EcCurve curve, EcPoint point, EcDraft workspace) {
        checkCurve(curve);
        checkPoint(point);
        checkWorkspace(workspace);
        return !point.isInfinity() && isOnCurve(curve, point, workspace);
    }

    private static void selectFromTable(EcPrecomputeTable table, int digit, EcPoint out) {
        out.setInfinity();
        for (int i = 0; i < table.size(); i++) {
            select(constantTimeEqual(digit, i), table.pointRef(i), out, out);
        }
    }

    private static int scalarWindow(Uint256 scalar, int offset, int width) {
        int v = 0;
        for (int i = 0; i < width && offset + i < Uint256.BIT_SIZE; i++) {
            if (scalar.testBit(offset + i)) {
                v |= 1 << i;
            }
        }
        return v;
    }

    private static int constantTimeEqual(int a, int b) {
        int x = a ^ b;
        return ((x | -x) >>> 31) ^ 1;
    }

    private static void checkCurve(EcCurve curve) {
        if (curve == null) {
            throw new GmSSLException("Null EC curve");
        }
    }

    private static void checkPoint(EcPoint point) {
        if (point == null) {
            throw new GmSSLException("Null EC point");
        }
    }

    private static void checkScalar(Uint256 scalar) {
        if (scalar == null) {
            throw new GmSSLException("Null EC scalar");
        }
    }

    private static void checkWorkspace(EcDraft workspace) {
        if (workspace == null) {
            throw new GmSSLException("Null EC draft");
        }
    }

    private static void checkPointArray(EcPoint[] points, int offset, int length) {
        if (offset < 0 || length < 0 || offset > points.length - length) {
            throw new GmSSLException("Invalid EC point array range");
        }
    }
}
