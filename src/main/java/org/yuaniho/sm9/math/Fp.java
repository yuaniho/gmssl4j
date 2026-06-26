package org.yuaniho.sm9.math;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.math.ModDraft;
import org.yuaniho.crypto.math.PrimeMod;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.sm9.base.Sm9Constants;

import java.math.BigInteger;
import java.util.Objects;

public final class Fp {
    public static final int BYTE_SIZE = 32;
    private static final PrimeMod MOD = PrimeMod.of(new Sm9PrimeMod());
    private static final ThreadLocal<ModDraft> DRAFT = ThreadLocal.withInitial(ModDraft::new);

    public static final Fp ZERO = new Fp(Uint256.zero(), false);
    public static final Fp ONE = new Fp(Uint256.one(), false);
    public static final Fp TWO = new Fp(Uint256.of(2, 0, 0, 0), false);
    public static final Fp THREE = new Fp(Uint256.of(3, 0, 0, 0), false);
    public static final Fp FIVE = new Fp(Uint256.of(5, 0, 0, 0), false);

    private final Uint256 v;

    private Fp(BigInteger value) {
        if (value == null) {
            throw new GmSSLException("Null SM9 field element");
        }
        Uint256 normal = fromBigInteger(value);
        MOD.normalize(normal, DRAFT.get());
        this.v = Sm9Montgomery.toMontgomery(normal);
    }

    private Fp(Uint256 value) {
        this(value, false);
    }

    private Fp(Uint256 value, boolean montgomery) {
        if (value == null) {
            throw new GmSSLException("Null SM9 field element");
        }
        if (montgomery) {
            this.v = value.copy().clearOverflow();
        } else {
            Uint256 normal = value.copy().clearOverflow();
            MOD.normalize(normal, DRAFT.get());
            this.v = Sm9Montgomery.toMontgomery(normal);
        }
    }

    public static Fp of(BigInteger value) {
        return new Fp(value);
    }

    public static Fp of(Uint256 value) {
        return new Fp(value);
    }

    public static Fp fromHex(String hex) {
        if (hex == null || hex.isEmpty() || hex.length() > BYTE_SIZE * 2) {
            throw new GmSSLException("Invalid SM9 field hex");
        }
        String fixed = "0".repeat(BYTE_SIZE * 2 - hex.length()) + hex;
        return fromBytes(Uint256.fromHex(fixed).toBytes());
    }

    public static Fp fromBytes(byte[] bytes) {
        if (bytes == null || bytes.length != BYTE_SIZE) {
            throw new GmSSLException("Invalid SM9 field bytes");
        }
        return fromBytes(bytes, 0);
    }

    public static Fp fromBytes(byte[] bytes, int offset) {
        if (bytes == null || offset < 0 || offset > bytes.length - BYTE_SIZE) {
            throw new GmSSLException("Invalid SM9 field bytes");
        }
        Uint256 value = Uint256.fromBytes(bytes, offset);
        if (value.compareTo(Sm9Constants.P_UINT) >= 0) {
            throw new GmSSLException("SM9 field element out of range");
        }
        return new Fp(value, false);
    }

    public BigInteger value() {
        return toBigInteger(Sm9Montgomery.fromMontgomery(v));
    }

    Uint256 uint() {
        return Sm9Montgomery.fromMontgomery(v);
    }

    public boolean isZero() {
        return v.isZero();
    }

    public Fp add(Fp other) {
        ModDraft draft = DRAFT.get();
        return new Fp(MOD.add(v, check(other).v, Uint256.zero(), draft), true);
    }

    public Fp subtract(Fp other) {
        ModDraft draft = DRAFT.get();
        return new Fp(MOD.subtract(v, check(other).v, Uint256.zero(), draft), true);
    }

    public Fp negate() {
        if (isZero()) {
            return this;
        }
        ModDraft draft = DRAFT.get();
        return new Fp(MOD.negate(v, Uint256.zero(), draft), true);
    }

    public Fp doubleValue() {
        return add(this);
    }

    public Fp triple() {
        return doubleValue().add(this);
    }

    public Fp half() {
        Uint256 x = v.copy();
        if (x.isOdd()) {
            x.add(Sm9Constants.P_UINT);
            boolean carry = x.isOverflow();
            x.clearOverflow().shiftRightOne();
            if (carry) {
                x.set(x.limb(0), x.limb(1), x.limb(2), x.limb(3) | Long.MIN_VALUE);
            }
            return new Fp(x, true);
        }
        return new Fp(x.shiftRightOne(), true);
    }

    public Fp multiply(Fp other) {
        return new Fp(Sm9Montgomery.multiply(v, check(other).v), true);
    }

    public Fp square() {
        return new Fp(Sm9Montgomery.square(v), true);
    }

    public Fp inverse() {
        if (isZero()) {
            throw new GmSSLException("Zero has no SM9 field inverse");
        }
        ModDraft draft = DRAFT.get();
        Uint256 normal = Sm9Montgomery.fromMontgomery(v);
        return new Fp(MOD.inverse(normal, Uint256.zero(), draft), false);
    }

    public Fp pow(BigInteger exponent) {
        if (exponent == null || exponent.signum() < 0) {
            throw new GmSSLException("Invalid SM9 field exponent");
        }
        Fp result = ONE;
        Fp base = this;
        BigInteger e = exponent;
        while (e.signum() != 0) {
            if (e.testBit(0)) {
                result = result.multiply(base);
            }
            e = e.shiftRight(1);
            if (e.signum() != 0) {
                base = base.square();
            }
        }
        return result;
    }

    public byte[] toBytes() {
        return Sm9Montgomery.fromMontgomery(v).toBytes();
    }

    public String toHex() {
        return Sm9Montgomery.fromMontgomery(v).toHex();
    }

    @Override
    public boolean equals(Object obj) {
        return obj instanceof Fp other && v.equals(other.v);
    }

    @Override
    public int hashCode() {
        return v.hashCode();
    }

    @Override
    public String toString() {
        return toHex();
    }

    private static Fp check(Fp value) {
        return Objects.requireNonNull(value, "Null SM9 field element");
    }

    private static Uint256 fromBigInteger(BigInteger value) {
        byte[] bytes = value.mod(Sm9Constants.P).toByteArray();
        byte[] fixed = new byte[BYTE_SIZE];
        int copyLen = Math.min(bytes.length, fixed.length);
        System.arraycopy(bytes, bytes.length - copyLen, fixed, fixed.length - copyLen, copyLen);
        return Uint256.fromBytes(fixed);
    }

    private static BigInteger toBigInteger(Uint256 value) {
        return new BigInteger(1, value.toBytes());
    }
}
