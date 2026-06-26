package org.yuaniho.sm2.key;


import org.yuaniho.sm2.curve.Sm2Curve;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.tag.AlgorithmTag;

import javax.security.auth.Destroyable;
import javax.security.auth.DestroyFailedException;
import java.security.PrivateKey;

public final class Sm2PrivateKey implements PrivateKey, Destroyable {
    private static final long serialVersionUID = 1L;

    private final EcCurve curve;
    private final Uint256 d;
    private boolean destroyed;

    public Sm2PrivateKey(Uint256 d) {
        this(Sm2Curve.curve(), d);
    }

    public Sm2PrivateKey(EcCurve curve, Uint256 d) {
        if (curve == null || d == null) {
            throw new GmSSLException("Invalid SM2 private key");
        }
        if (d.isZero() || d.compareTo(curve.n()) >= 0) {
            throw new GmSSLException("SM2 private key out of range");
        }

        this.curve = curve;
        this.d = d.copy().clearOverflow();
        this.destroyed = false;
    }

    public EcCurve curve() {
        checkNotDestroyed();
        return curve;
    }

    public Uint256 value() {
        checkNotDestroyed();
        return d.copy().clearOverflow();
    }

    public Uint256 valueRef() {
        checkNotDestroyed();
        return d;
    }

    @Override
    public String getAlgorithm() {
        return AlgorithmTag.SM2;
    }

    @Override
    public String getFormat() {
        return "PKCS#8";
    }

    @Override
    public byte[] getEncoded() {
        return Sm2Keys.encodePrivateKeyPkcs8(this);
    }

    @Override
    public void destroy() throws DestroyFailedException {
        d.clear();
        destroyed = true;
    }

    @Override
    public boolean isDestroyed() {
        return destroyed;
    }

    private void checkNotDestroyed() {
        if (destroyed) {
            throw new GmSSLException("SM2 private key is destroyed");
        }
    }
}
