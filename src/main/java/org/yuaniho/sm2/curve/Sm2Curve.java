package org.yuaniho.sm2.curve;

import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.math.PrimeMod;
import org.yuaniho.crypto.math.Uint256;

public final class Sm2Curve {
    private static final EcCurve CURVE = new EcCurve(
            "sm2p256v1",
            Uint256.fromHex("fffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff"),
            Uint256.fromHex("fffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffc"),
            Uint256.fromHex("28e9fa9e9d9f5e344d5a9e4bcf6509a7f39789f515ab8f92ddbcbd414d940e93"),
            Uint256.fromHex("fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123"),
            Uint256.fromHex("32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7"),
            Uint256.fromHex("bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0"),
            new PrimeMod(new Sm2PrimeMod())
    );

    private Sm2Curve() {}

    public static EcCurve curve() {
        return CURVE;
    }
}
