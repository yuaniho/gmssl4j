package org.yuaniho.crypto.math;

import org.yuaniho.core.GmSSLException;

import java.math.BigInteger;

public final class BarrettMod {
    private static final BigInteger TWO_512 = BigInteger.ONE.shiftLeft(Uint512.BIT_SIZE);
    private static final BigInteger MASK_256 = BigInteger.ONE.shiftLeft(Uint256.BIT_SIZE).subtract(BigInteger.ONE);

    private final Uint256 modulus;
    private final BigInteger modulusBig;
    private final BigInteger mu;

    public BarrettMod(Uint256 modulus) {
        checkModulus(modulus);
        this.modulus = modulus.copy().clearOverflow();
        this.modulusBig = toBigInteger(this.modulus);
        this.mu = TWO_512.divide(modulusBig);
    }

    public static BarrettMod of(Uint256 modulus) {
        return new BarrettMod(modulus);
    }

    public Uint256 modulus() {
        return modulus.copy();
    }

    public Uint256 reduce(Uint512 value) {
        return reduce(value, Uint256.zero(), new ModDraft());
    }

    public Uint256 reduce(Uint512 value, Uint256 out, ModDraft draft) {
        if (value == null) {
            throw new GmSSLException("Null uint512 value");
        }
        checkValue(out);
        checkDraft(draft);

        BigInteger x = toBigInteger(value);
        BigInteger q = x.multiply(mu).shiftRight(Uint512.BIT_SIZE);
        BigInteger r = x.subtract(q.multiply(modulusBig));
        while (r.signum() < 0) {
            r = r.add(modulusBig);
        }
        while (r.compareTo(modulusBig) >= 0) {
            r = r.subtract(modulusBig);
        }
        return out.setBytes(toFixedBytes(r.and(MASK_256), Uint256.BYTE_SIZE));
    }

    public Uint256 multiply(Uint256 left, Uint256 right, Uint256 out, ModDraft draft) {
        checkValue(left);
        checkValue(right);
        checkValue(out);
        checkDraft(draft);

        Uint512 product = left.multiply(right, draft.uint);
        return reduce(product, out, draft);
    }

    public Uint256 square(Uint256 value, Uint256 out, ModDraft draft) {
        return multiply(value, value, out, draft);
    }

    private static void checkModulus(Uint256 modulus) {
        checkValue(modulus);
        if (modulus.compareTo(1, 0, 0, 0) <= 0) {
            throw new GmSSLException("Invalid Barrett modulus");
        }
    }

    private static void checkValue(Uint256 value) {
        if (value == null) {
            throw new GmSSLException("Null uint256 value");
        }
    }

    private static void checkDraft(ModDraft draft) {
        if (draft == null) {
            throw new GmSSLException("Null mod draft");
        }
    }

    private static BigInteger toBigInteger(Uint256 value) {
        return new BigInteger(1, value.toBytes());
    }

    private static BigInteger toBigInteger(Uint512 value) {
        return new BigInteger(1, value.toBytes());
    }

    private static byte[] toFixedBytes(BigInteger value, int length) {
        byte[] bytes = value.toByteArray();
        byte[] fixed = new byte[length];
        int copyLen = Math.min(bytes.length, fixed.length);
        System.arraycopy(bytes, bytes.length - copyLen, fixed, fixed.length - copyLen, copyLen);
        return fixed;
    }
}
