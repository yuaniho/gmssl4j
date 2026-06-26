package org.yuaniho.sm9.sign;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.sm9.math.G1Point;

public record Sm9Signature(Uint256 h, G1Point s) {
    public Sm9Signature {
        if (h == null || s == null) {
            throw new GmSSLException("Invalid SM9 signature");
        }
        if (!Sm9Signer.isValidScalar(h)) {
            throw new GmSSLException("SM9 signature hash out of range");
        }
        if (s.isInfinity() || !s.isOnCurve()) {
            throw new GmSSLException("Invalid SM9 signature point");
        }
        h = h.copy().clearOverflow();
    }

    @Override
    public Uint256 h() {
        return h.copy().clearOverflow();
    }

    Uint256 hRef() {
        return h;
    }
}
