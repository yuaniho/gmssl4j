package org.yuaniho.sm9.math;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.math.LIRandom;
import org.yuaniho.crypto.math.ModDraft;
import org.yuaniho.crypto.math.OrderMod;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.crypto.math.Uint512;
import org.yuaniho.sm9.base.Sm9Constants;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Objects;

public final class Fn {
    private static final OrderMod MOD = OrderMod.of(Sm9Constants.N_UINT);
    private static final OrderMod HASH_MOD = OrderMod.of(Sm9Constants.N_UINT.copy().subtract(Uint256.one()));
    private static final ThreadLocal<ModDraft> DRAFT = ThreadLocal.withInitial(ModDraft::new);

    private final Uint256 v;

    private Fn(BigInteger value) {
        if (value == null) {
            throw new GmSSLException("Null SM9 scalar");
        }
        this.v = fromBigInteger(value);
        MOD.normalize(this.v, DRAFT.get());
    }

    private Fn(Uint256 value, boolean normalize) {
        if (value == null) {
            throw new GmSSLException("Null SM9 scalar");
        }
        this.v = value.copy().clearOverflow();
        if (normalize) {
            MOD.normalize(this.v, DRAFT.get());
        }
    }

    public static Fn of(BigInteger value) {
        return new Fn(value);
    }

    public static Fn of(Uint256 value) {
        return new Fn(value, true);
    }

    public static Fn inRange(Uint256 value) {
        if (!isValid(value)) {
            throw new GmSSLException("SM9 scalar out of range");
        }
        return new Fn(value, false);
    }

    public static Fn random(SecureRandom random) {
        if (random == null) {
            throw new GmSSLException("Null random source");
        }
        return new Fn(LIRandom.nonZeroOrderElement(MOD, Uint256.zero(), random), false);
    }

    public static Fn fromHash(byte[] hash) {
        if (hash == null || hash.length == 0 || hash.length > Uint512.BYTE_SIZE) {
            throw new GmSSLException("Invalid SM9 H1/H2 reduction input");
        }
        byte[] fixed = new byte[Uint512.BYTE_SIZE];
        System.arraycopy(hash, 0, fixed, fixed.length - hash.length, hash.length);
        ModDraft draft = DRAFT.get();
        try {
            Uint256 h = HASH_MOD.reduce(Uint512.fromBytes(fixed), Uint256.zero(), draft);
            h.add(Uint256.one());
            return new Fn(h, false);
        } finally {
            java.util.Arrays.fill(fixed, (byte) 0);
        }
    }

    public BigInteger value() {
        return toBigInteger(v);
    }

    Uint256 uint() {
        return v.copy();
    }

    public Uint256 toUint256() {
        return v.copy();
    }

    public byte[] toBytes() {
        return v.toBytes();
    }

    public boolean isZero() {
        return v.isZero();
    }

    public Fn add(Fn other) {
        ModDraft draft = DRAFT.get();
        return new Fn(MOD.add(v, check(other).v, Uint256.zero(), draft), false);
    }

    public Fn subtract(Fn other) {
        ModDraft draft = DRAFT.get();
        return new Fn(MOD.subtract(v, check(other).v, Uint256.zero(), draft), false);
    }

    public Fn multiply(Fn other) {
        ModDraft draft = DRAFT.get();
        return new Fn(MOD.multiply(v, check(other).v, Uint256.zero(), draft), false);
    }

    public Fn inverse() {
        if (isZero()) {
            throw new GmSSLException("Zero has no SM9 scalar inverse");
        }
        ModDraft draft = DRAFT.get();
        return new Fn(MOD.inverse(v, Uint256.zero(), draft), false);
    }

    @Override
    public boolean equals(Object obj) {
        return obj instanceof Fn other && v.equals(other.v);
    }

    @Override
    public int hashCode() {
        return v.hashCode();
    }

    @Override
    public String toString() {
        return v.toHex();
    }

    private static Fn check(Fn value) {
        return Objects.requireNonNull(value, "Null SM9 scalar");
    }

    public static boolean isValid(Uint256 value) {
        return value != null && !value.isZero() && value.compareTo(Sm9Constants.N_UINT) < 0;
    }

    private static Uint256 fromBigInteger(BigInteger value) {
        byte[] bytes = value.mod(Sm9Constants.N).toByteArray();
        byte[] fixed = new byte[Uint256.BYTE_SIZE];
        int copyLen = Math.min(bytes.length, fixed.length);
        System.arraycopy(bytes, bytes.length - copyLen, fixed, fixed.length - copyLen, copyLen);
        return Uint256.fromBytes(fixed);
    }

    private static BigInteger toBigInteger(Uint256 value) {
        return new BigInteger(1, value.toBytes());
    }
}
