package org.yuaniho.sm2.expand.ring;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.math.Uint256;

public final class Sm2RingSignature {
    private final Uint256 r;
    private final Uint256[] s;

    public Sm2RingSignature(Uint256 r, Uint256[] s) {
        if (r == null || s == null || s.length == 0 || s.length > Sm2RingSigner.MAX_SIGNERS) {
            throw new GmSSLException("Invalid SM2 ring signature");
        }

        this.r = r.copy().clearOverflow();
        this.s = new Uint256[s.length];
        for (int i = 0; i < s.length; i++) {
            if (s[i] == null) {
                throw new GmSSLException("Invalid SM2 ring signature");
            }
            this.s[i] = s[i].copy().clearOverflow();
        }
    }

    public Uint256 r() {
        return r.copy().clearOverflow();
    }

    public Uint256 rRef() {
        return r;
    }

    public Uint256[] s() {
        Uint256[] out = new Uint256[s.length];
        for (int i = 0; i < s.length; i++) {
            out[i] = s[i].copy().clearOverflow();
        }
        return out;
    }

    public Uint256 s(int index) {
        return sRef(index).copy().clearOverflow();
    }

    public Uint256 sRef(int index) {
        if (index < 0 || index >= s.length) {
            throw new GmSSLException("SM2 ring signature index out of range");
        }
        return s[index];
    }

    public int signerCount() {
        return s.length;
    }
}
