package org.yuaniho.sm2.curve;

import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.ec.EcDraft;
import org.yuaniho.crypto.ec.EcMath;
import org.yuaniho.crypto.ec.EcPoint;
import org.yuaniho.crypto.ec.EcPrecomputeTable;
import org.yuaniho.crypto.math.Uint256;

public final class Sm2Precompute {
    private static final String CURVE_NAME = "sm2p256v1";
    private static final int GENERATOR_WINDOW_SIZE = 5;
    private static final EcCurve CURVE = Sm2Curve.curve();
    private static final EcPrecomputeTable GENERATOR_TABLE =
            EcMath.precompute(CURVE, CURVE.generator(), GENERATOR_WINDOW_SIZE, new EcDraft());

    private Sm2Precompute() {}

    public static EcPoint generatorMultiply(EcCurve curve, Uint256 scalar, EcPoint out, EcDraft draft) {
        if (isSm2Curve(curve)) {
            return EcMath.fixedWindowMultiply(curve, GENERATOR_TABLE, scalar, out, draft);
        }
        return EcMath.generatorMultiply(curve, scalar, out, draft);
    }

    public static EcPoint doubleScalarMultiply(EcCurve curve, Uint256 gScalar, EcPoint point, EcPrecomputeTable pointTable,
                                        Uint256 pointScalar, EcPoint out, EcDraft draft) {
        if (isSm2Curve(curve)) {
            return EcMath.doubleScalarMultiply(curve, GENERATOR_TABLE, gScalar, pointTable, pointScalar, out, draft);
        }
        return EcMath.doubleScalarMultiply(curve, gScalar, point, pointScalar, out, draft);
    }

    private static boolean isSm2Curve(EcCurve curve) {
        return curve != null && CURVE_NAME.equals(curve.name());
    }
}
