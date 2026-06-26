package org.yuaniho.sm2.sign;

import org.yuaniho.sm2.curve.Sm2Curve;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.math.Uint256;

public record Sm2Signature(
        EcCurve curve,
        Uint256 r,
        Uint256 s)
{
    public Sm2Signature(Uint256 r, Uint256 s) {
        this(Sm2Curve.curve(), r, s);
    }

    public Sm2Signature(EcCurve curve, Uint256 r, Uint256 s) {
        if (curve == null || r == null || s == null) {
            throw new GmSSLException("Invalid SM2 signature");
        }
        if (r.isZero() || s.isZero() || r.compareTo(curve.n()) >= 0 || s.compareTo(curve.n()) >= 0) {
            throw new GmSSLException("SM2 signature value out of range");
        }

        this.curve = curve;
        this.r = r.copy().clearOverflow();
        this.s = s.copy().clearOverflow();
    }

    @Override
    public Uint256 r() {
        return r.copy().clearOverflow();
    }

    public Uint256 rRef() {
        return r;
    }

    @Override
    public Uint256 s() {
        return s.copy().clearOverflow();
    }

    public Uint256 sRef() {
        return s;
    }
}
