package org.yuaniho.sm2.sign;

import org.yuaniho.sm2.curve.Sm2Curve;
import org.yuaniho.sm2.key.Sm2PublicKey;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.ec.EcPoint;
import org.yuaniho.sm3.Sm3Digest;

public final class Sm2ZA {
    private static final byte[] DEFAULT_USER_ID = "1234567812345678".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    private static final byte[] CURVE_PARAMETERS = curveParameters();

    private Sm2ZA() {}

    public static byte[] defaultUserId() {
        return DEFAULT_USER_ID.clone();
    }
    public static byte[] computeDefault(Sm2PublicKey publicKey) {
        return compute(publicKey, DEFAULT_USER_ID);
    }

    public static byte[] compute(Sm2PublicKey publicKey, byte[] userId) {
        if (publicKey == null || userId == null) {
            throw new GmSSLException("Invalid SM2 Z input");
        }
        if (userId.length > 8191) {
            throw new GmSSLException("SM2 user ID too long");
        }

        EcPoint point = publicKey.pointRef();
        byte[] entl = new byte[2];
        byte[] coordinate = new byte[EcCurve.FIELD_SIZE];
        int bitLen = userId.length << 3;
        entl[0] = (byte) (bitLen >>> 8);
        entl[1] = (byte) bitLen;

        Sm3Digest digest = new Sm3Digest();
        digest.update(entl);
        digest.update(userId);
        digest.update(CURVE_PARAMETERS);
        point.x().toBytes(coordinate, 0);
        digest.update(coordinate);
        point.y().toBytes(coordinate, 0);
        digest.update(coordinate);

        Bytes.clear(entl);
        Bytes.clear(coordinate);
        return digest.doFinal();
    }

    private static byte[] curveParameters() {
        EcCurve curve = Sm2Curve.curve();
        byte[] output = new byte[EcCurve.FIELD_SIZE * 4];
        curve.a().toBytes(output, 0);
        curve.b().toBytes(output, EcCurve.FIELD_SIZE);
        curve.gx().toBytes(output, EcCurve.FIELD_SIZE * 2);
        curve.gy().toBytes(output, EcCurve.FIELD_SIZE * 3);
        return output;
    }
}
