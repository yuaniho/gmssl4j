package org.yuaniho.sm9.base;

import org.yuaniho.crypto.math.Uint256;

import java.math.BigInteger;

public final class Sm9Constants {
    public static final BigInteger P = new BigInteger(
            "b640000002a3a6f1d603ab4ff58ec74521f2934b1a7aeedbe56f9b27e351457d", 16);
    public static final BigInteger N = new BigInteger(
            "b640000002a3a6f1d603ab4ff58ec74449f2934b18ea8beee56ee19cd69ecf25", 16);
    public static final Uint256 P_UINT = Uint256.fromHex(
            "b640000002a3a6f1d603ab4ff58ec74521f2934b1a7aeedbe56f9b27e351457d");
    public static final Uint256 N_UINT = Uint256.fromHex(
            "b640000002a3a6f1d603ab4ff58ec74449f2934b18ea8beee56ee19cd69ecf25");

    static final BigInteger TWO = BigInteger.valueOf(2);
    static final BigInteger THREE = BigInteger.valueOf(3);
    static final BigInteger FIVE = BigInteger.valueOf(5);

    static final String MILLER_ABITS =
            "00100000000000000000000000000000000010000101100020200101000020";

    static final BigInteger FINAL_EXPONENT = P.pow(12).subtract(BigInteger.ONE).divide(N);

    public static final String ALPHA1_HEX =
            "3f23ea58e5720bdb843c6cfa9c08674947c5c86e0ddd04eda91d8354377b698b";
    public static final String ALPHA2_HEX =
            "f300000002a3a6f2780272354f8b78f4d5fc11967be65334";

    private Sm9Constants() {}
}
