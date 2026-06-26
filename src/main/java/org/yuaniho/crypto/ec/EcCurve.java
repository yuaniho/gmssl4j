package org.yuaniho.crypto.ec;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.math.OrderMod;
import org.yuaniho.crypto.math.PrimeMod;
import org.yuaniho.crypto.math.Uint256;

public final class EcCurve {
    public static final int FIELD_SIZE = Uint256.BYTE_SIZE;

    final String name;
    final Uint256 p;
    final Uint256 a;
    final Uint256 b;
    final Uint256 n;
    final Uint256 gx;
    final Uint256 gy;
    final PrimeMod field;
    final OrderMod order;

    public EcCurve(String name, Uint256 p, Uint256 a, Uint256 b, Uint256 n, Uint256 gx, Uint256 gy) {
        this(name, p, a, b, n, gx, gy, PrimeMod.of(p));
    }

    public EcCurve(
            String name,
            Uint256 p,
            Uint256 a,
            Uint256 b,
            Uint256 n,
            Uint256 gx,
            Uint256 gy,
            PrimeMod field) {
        if (name == null || p == null || a == null || b == null || n == null || gx == null || gy == null) {
            throw new GmSSLException("Invalid EC curve");
        }
        if (field == null || !field.modulus().equals(p)) {
            throw new GmSSLException("Invalid EC curve field");
        }

        this.name = name;
        this.p = p.copy().clearOverflow();
        this.a = a.copy().clearOverflow();
        this.b = b.copy().clearOverflow();
        this.n = n.copy().clearOverflow();
        this.gx = gx.copy().clearOverflow();
        this.gy = gy.copy().clearOverflow();
        this.field = field;
        this.order = OrderMod.of(this.n);
    }

    public static EcCurve sm2p256v1() {
        return new EcCurve(
                "sm2p256v1",
                Uint256.fromHex("fffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff"),
                Uint256.fromHex("fffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffc"),
                Uint256.fromHex("28e9fa9e9d9f5e344d5a9e4bcf6509a7f39789f515ab8f92ddbcbd414d940e93"),
                Uint256.fromHex("fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123"),
                Uint256.fromHex("32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7"),
                Uint256.fromHex("bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0")
        );
    }

    public String name() {
        return name;
    }

    public Uint256 p() {
        return p.copy();
    }

    public Uint256 a() {
        return a.copy();
    }

    public Uint256 b() {
        return b.copy();
    }

    public Uint256 n() {
        return n.copy();
    }

    public Uint256 gx() {
        return gx.copy();
    }

    public Uint256 gy() {
        return gy.copy();
    }

    public PrimeMod field() {
        return field;
    }

    public OrderMod order() {
        return order;
    }

    public EcPoint generator() {
        return EcPoint.affine(gx, gy);
    }
}
