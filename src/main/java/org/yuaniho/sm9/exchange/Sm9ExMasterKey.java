package org.yuaniho.sm9.exchange;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.SecureRandoms;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.sm9.math.Fn;
import org.yuaniho.sm9.math.G1Point;
import org.yuaniho.sm9.math.G2Point;
import org.yuaniho.sm9.base.Sm9Constants;
import org.yuaniho.sm9.base.Sm9Hash;

import java.math.BigInteger;
import java.security.SecureRandom;

public record Sm9ExMasterKey(
        Uint256 scalar,
        G1Point publicPoint)
{
    public Sm9ExMasterKey {
        if (!Fn.isValid(scalar)) {
            throw new GmSSLException("Invalid SM9 key exchange master secret");
        }
        if (publicPoint == null || publicPoint.isInfinity() || !publicPoint.isOnCurve()) {
            throw new GmSSLException("Invalid SM9 key exchange master public key");
        }
        scalar = scalar.copy().clearOverflow();
    }

    public static Sm9ExMasterKey generate() {
        return generate(SecureRandoms.getDefault());
    }

    public static Sm9ExMasterKey generate(SecureRandom random) {
        if (random == null) {
            throw new GmSSLException("Null random source");
        }
        return of(Fn.random(random).toUint256());
    }

    public static Sm9ExMasterKey of(Uint256 scalar) {
        Fn secret = Fn.inRange(scalar);
        return new Sm9ExMasterKey(secret.toUint256(), G1Point.GENERATOR.multiply(secret.toUint256()));
    }

    public static Sm9ExMasterKey of(BigInteger scalar) {
        if (scalar == null || scalar.signum() <= 0 || scalar.compareTo(Sm9Constants.N) >= 0) {
            throw new GmSSLException("Invalid SM9 key exchange master secret");
        }
        return of(Fn.of(scalar).toUint256());
    }

    @Override
    public Uint256 scalar() {
        return scalar.copy().clearOverflow();
    }

    Uint256 scalarRef() {
        return scalar;
    }

    public Sm9ExPublicKey publicKey() {
        return new Sm9ExPublicKey(publicPoint);
    }

    public Sm9ExPrivateKey generatePrivateKey(byte[] id) {
        Fn h1 = Sm9Hash.h1(id, Sm9Hash.HID_EXCH);
        Fn secret = Fn.inRange(scalar);
        Fn t1 = h1.add(secret);
        if (t1.isZero()) {
            throw new GmSSLException("Invalid SM9 key exchange private key extraction scalar");
        }
        Fn t2 = secret.multiply(t1.inverse());
        return new Sm9ExPrivateKey(G2Point.GENERATOR.multiply(t2.toUint256()), publicPoint);
    }
}
