package org.yuaniho.sm9.sign;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.SecureRandoms;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.sm9.base.Sm9Hash;
import org.yuaniho.sm9.math.Fn;
import org.yuaniho.sm9.math.G1Point;
import org.yuaniho.sm9.math.G2Point;
import org.yuaniho.sm9.base.Sm9Constants;

import java.math.BigInteger;
import java.security.SecureRandom;

public record Sm9SignMasterKey(Uint256 scalar, G2Point publicPoint) {
    public Sm9SignMasterKey {
        if (!Sm9Signer.isValidScalar(scalar)) {
            throw new GmSSLException("Invalid SM9 sign master secret");
        }
        if (publicPoint == null || publicPoint.isInfinity() || !publicPoint.isOnCurve()) {
            throw new GmSSLException("Invalid SM9 sign master public key");
        }
        scalar = scalar.copy().clearOverflow();
        publicPoint = publicPoint.toAffine();
    }

    public static Sm9SignMasterKey generate() {
        return generate(SecureRandoms.getDefault());
    }

    public static Sm9SignMasterKey generate(SecureRandom random) {
        if (random == null) {
            throw new GmSSLException("Null random source");
        }
        return of(Sm9Signer.randomScalar(random));
    }

    public static Sm9SignMasterKey of(Uint256 scalar) {
        Fn secret = Fn.inRange(scalar);
        return new Sm9SignMasterKey(secret.toUint256(), G2Point.GENERATOR.multiply(secret.toUint256()));
    }

    public static Sm9SignMasterKey of(BigInteger scalar) {
        if (scalar == null || scalar.signum() <= 0 || scalar.compareTo(Sm9Constants.N) >= 0) {
            throw new GmSSLException("Invalid SM9 sign master secret");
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

    public Sm9SignPublicKey publicKey() {
        return new Sm9SignPublicKey(publicPoint);
    }

    public Sm9SignPrivateKey generatePrivateKey(byte[] id) {
        Fn h1 = Sm9Hash.h1(id);
        Fn secret = Fn.inRange(scalar);
        Fn t1 = h1.add(secret);
        if (t1.isZero()) {
            throw new GmSSLException("Invalid SM9 private key extraction scalar");
        }
        Fn t2 = secret.multiply(t1.inverse());
        return new Sm9SignPrivateKey(G1Point.GENERATOR.multiply(t2.toUint256()), publicPoint);
    }
}
