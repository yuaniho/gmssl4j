package org.yuaniho.crypto.math;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.Hex;

import static org.yuaniho.core.Endian.*;

public final class Uint256 implements Comparable<Uint256> {
    public static final int BYTE_SIZE = 32;
    public static final int LIMB_SIZE = 4;
    public static final int BIT_SIZE = 256;

    private long l0;
    private long l1;
    private long l2;
    private long l3;
    private boolean overflow;

    private Uint256(long l0, long l1, long l2, long l3, boolean overflow) {
        this.l0 = l0;
        this.l1 = l1;
        this.l2 = l2;
        this.l3 = l3;
        this.overflow = overflow;
    }

    public static Uint256 of(long l0, long l1, long l2, long l3) {
        return new Uint256(l0, l1, l2, l3, false);
    }

    public static Uint256 zero() {
        return new Uint256(0, 0, 0, 0, false);
    }

    public static Uint256 one() {
        return new Uint256(1, 0, 0, 0, false);
    }

    public static Uint256 maxValue() {
        return new Uint256(-1L, -1L, -1L, -1L, false);
    }

    public static Uint256 fromLimbsLE(long[] limbs) {
        return zero().setLimbsLE(limbs);
    }

    public static Uint256 fromBytes(byte[] input) {
        return fromBytes(input, 0);
    }

    public static Uint256 fromBytes(byte[] input, int offset) {
        Bytes.checkRange(input, offset, BYTE_SIZE);
        return zero().setBytes(input, offset);
    }

    public Uint256 setLimbsLE(long[] limbs) {
        return setLimbsLE(limbs, 0);
    }

    public Uint256 setLimbsLE(long[] limbs, int offset) {
        checkLimbs(limbs, offset, LIMB_SIZE);
        return set(limbs[offset], limbs[offset + 1], limbs[offset + 2], limbs[offset + 3], false);
    }

    public Uint256 setBytes(byte[] input) {
        return setBytes(input, 0);
    }

    public Uint256 setBytes(byte[] input, int offset) {
        Bytes.checkRange(input, offset, BYTE_SIZE);
        return set(
                getLongBE(input, offset + 24),
                getLongBE(input, offset + 16),
                getLongBE(input, offset + 8),
                getLongBE(input, offset),
                false
        );
    }

    public static Uint256 fromHex(String hex) {
        byte[] bytes = Hex.decode(hex);
        if (bytes.length != BYTE_SIZE) {
            throw new GmSSLException("Invalid uint256 hex length");
        }
        return fromBytes(bytes);
    }

    public byte[] toBytes() {
        byte[] output = new byte[BYTE_SIZE];
        toBytes(output, 0);
        return output;
    }

    public void toBytes(byte[] output, int offset) {
        Bytes.checkRange(output, offset, BYTE_SIZE);
        putLongBE(output, offset, l3);
        putLongBE(output, offset + 8, l2);
        putLongBE(output, offset + 16, l1);
        putLongBE(output, offset + 24, l0);
    }

    public String toHex() {
        return Hex.encode(toBytes());
    }

    public boolean isZero() {
        return (l0 | l1 | l2 | l3) == 0;
    }

    public boolean isOverflow() {
        return overflow;
    }

    public Uint256 clearOverflow() {
        overflow = false;
        return this;
    }

    public Uint256 clear() {
        return set(0, 0, 0, 0, false);
    }

    public Uint256 set(Uint256 other) {
        checkOther(other);
        return set(other.l0, other.l1, other.l2, other.l3, other.overflow);
    }

    public Uint256 set(long l0, long l1, long l2, long l3) {
        return set(l0, l1, l2, l3, false);
    }

    public Uint256 copy() {
        return new Uint256(l0, l1, l2, l3, overflow);
    }

    public boolean isOdd() {
        return (l0 & 1) != 0;
    }

    public boolean isEven() {
        return (l0 & 1) == 0;
    }

    public long limb(int index) {
        return switch (index) {
            case 0 -> l0;
            case 1 -> l1;
            case 2 -> l2;
            case 3 -> l3;
            default -> throw new GmSSLException("uint256 limb index out of range");
        };
    }

    public long[] toLimbsLE() {
        long[] output = new long[LIMB_SIZE];
        toLimbsLE(output, 0);
        return output;
    }

    public void toLimbsLE(long[] output, int offset) {
        checkLimbs(output, offset, LIMB_SIZE);
        output[offset] = l0;
        output[offset + 1] = l1;
        output[offset + 2] = l2;
        output[offset + 3] = l3;
    }

    public Uint256 add(Uint256 other) {
        checkOther(other);
        if (other.isZero()) {
            overflow = false;
            return clearOverflow();
        }
        if (isZero()) {
            return set(other.l0, other.l1, other.l2, other.l3, false);
        }

        long c = Uint256Core.add(this, l0, l1, l2, l3, other.l0, other.l1, other.l2, other.l3);
        overflow = c != 0;
        return this;
    }

    public Uint256 subtract(Uint256 other) {
        checkOther(other);
        if (other.isZero()) {
            overflow = false;
            return clearOverflow();
        }

        long b = Uint256Core.sub(this, l0, l1, l2, l3, other.l0, other.l1, other.l2, other.l3);
        overflow = b != 0;
        return this;
    }

    public Uint512 multiply(Uint256 other) {
        checkOther(other);
        if (isZero() || other.isZero()) {
            return Uint512.zero();
        }

        long[] z = new long[Uint512.LIMB_SIZE];
        Uint256Core.mul(z, 0, l0, l1, l2, l3, other.l0, other.l1, other.l2, other.l3);
        return Uint512.of(z[0], z[1], z[2], z[3], z[4], z[5], z[6], z[7]);
    }

    public Uint512 multiply(Uint256 other, Uint256Draft draft) {
        checkOther(other);
        checkDraft(draft);
        if (isZero() || other.isZero()) {
            return draft.product.value().clear();
        }

        long[] z = draft.product.limbs();
        Uint256Core.mul(z, 0, l0, l1, l2, l3, other.l0, other.l1, other.l2, other.l3);
        return draft.product.finish();
    }

    public Uint256 divide(Uint256 other) {
        checkOther(other);
        if (other.isZero()) {
            throw new GmSSLException("Divide by zero");
        }
        if (compareTo(other) < 0) {
            return set(0, 0, 0, 0, false);
        }
        if (other.compareTo(1, 0, 0, 0) == 0) {
            return clearOverflow();
        }
        return divide(other, new Uint256Draft());
    }

    public Uint256 divide(Uint256 other, Uint256Draft draft) {
        checkOther(other);
        checkDraft(draft);
        if (other.isZero()) {
            throw new GmSSLException("Divide by zero");
        }
        if (compareTo(other) < 0) {
            return set(0, 0, 0, 0, false);
        }
        if (other.compareTo(1, 0, 0, 0) == 0) {
            return clearOverflow();
        }

        Uint256 divisor = draft.divisor.set(other).clearOverflow();
        Uint256 quotient = draft.quotient.set(0, 0, 0, 0, false);
        Uint256 remainder = draft.remainder.set(this).clearOverflow();
        Uint256 shifted = draft.shifted;
        int otherBits = divisor.bitLength();

        while (remainder.compareTo(divisor) >= 0) {
            int shift = remainder.bitLength() - otherBits;
            shifted.set(divisor).shiftLeft(shift);
            if (shifted.compareTo(remainder) > 0) {
                shift--;
                shifted.set(divisor).shiftLeft(shift);
            }
            remainder = remainder.subtract(shifted);
            quotient = quotient.setBit(shift);
        }

        return set(quotient.l0, quotient.l1, quotient.l2, quotient.l3, false);
    }

    public Uint256 mod(Uint256 other) {
        checkOther(other);
        if (other.isZero()) {
            throw new GmSSLException("Divide by zero");
        }
        if (compareTo(other) < 0) {
            return clearOverflow();
        }
        if (other.compareTo(1, 0, 0, 0) == 0) {
            return set(0, 0, 0, 0, false);
        }
        return mod(other, new Uint256Draft());
    }

    public Uint256 mod(Uint256 other, Uint256Draft draft) {
        checkOther(other);
        checkDraft(draft);
        if (other.isZero()) {
            throw new GmSSLException("Divide by zero");
        }
        if (compareTo(other) < 0) {
            return clearOverflow();
        }
        if (other.compareTo(1, 0, 0, 0) == 0) {
            return set(0, 0, 0, 0, false);
        }

        Uint256 divisor = draft.divisor.set(other).clearOverflow();
        Uint256 remainder = draft.remainder.set(this).clearOverflow();
        Uint256 shifted = draft.shifted;
        int otherBits = divisor.bitLength();

        while (remainder.compareTo(divisor) >= 0) {
            int shift = remainder.bitLength() - otherBits;
            shifted.set(divisor).shiftLeft(shift);
            if (shifted.compareTo(remainder) > 0) {
                shift--;
                shifted.set(divisor).shiftLeft(shift);
            }
            remainder = remainder.subtract(shifted);
        }

        return set(remainder.l0, remainder.l1, remainder.l2, remainder.l3, false);
    }

    public Uint256 shiftLeft(int bits) {
        if (bits < 0) {
            throw new GmSSLException("Invalid uint256 shift");
        }
        if (bits == 0 || isZero()) {
            return clearOverflow();
        }
        if (bits >= BIT_SIZE) {
            return set(0, 0, 0, 0, true);
        }

        boolean overflow = bitLength() > BIT_SIZE - bits;
        int bitShift = bits & 63;
        int wordShift = bits >>> 6;

        if (bitShift == 0) {
            return switch (wordShift) {
                case 0 -> clearOverflow();
                case 1 -> set(0, l0, l1, l2, overflow);
                case 2 -> set(0, 0, l0, l1, overflow);
                case 3 -> set(0, 0, 0, l0, overflow);
                default -> set(0, 0, 0, 0, overflow);
            };
        }

        int r = Long.SIZE - bitShift;
        return switch (wordShift) {
            case 0 -> set(
                    l0 << bitShift,
                    (l1 << bitShift) | (l0 >>> r),
                    (l2 << bitShift) | (l1 >>> r),
                    (l3 << bitShift) | (l2 >>> r),
                    overflow
            );
            case 1 -> set(
                    0,
                    l0 << bitShift,
                    (l1 << bitShift) | (l0 >>> r),
                    (l2 << bitShift) | (l1 >>> r),
                    overflow
            );
            case 2 -> set(
                    0,
                    0,
                    l0 << bitShift,
                    (l1 << bitShift) | (l0 >>> r),
                    overflow
            );
            case 3 -> set(0, 0, 0, l0 << bitShift, overflow);
            default -> set(0, 0, 0, 0, overflow);
        };
    }

    public Uint256 shiftLeftOne() {
        if (isZero()) {
            return clearOverflow();
        }
        return set(l0 << 1, (l1 << 1) | (l0 >>> 63), (l2 << 1) | (l1 >>> 63), (l3 << 1) | (l2 >>> 63), l3 < 0);
    }

    public Uint256 shiftRight(int bits) {
        if (bits < 0) {
            throw new GmSSLException("Invalid uint256 shift");
        }
        if (bits >= BIT_SIZE) {
            return set(0, 0, 0, 0, false);
        }
        if (bits == 0 || isZero()) {
            return clearOverflow();
        }

        int bitShift = bits & 63;
        int wordShift = bits >>> 6;

        if (bitShift == 0) {
            return switch (wordShift) {
                case 0 -> clearOverflow();
                case 1 -> set(l1, l2, l3, 0, false);
                case 2 -> set(l2, l3, 0, 0, false);
                case 3 -> set(l3, 0, 0, 0, false);
                default -> set(0, 0, 0, 0, false);
            };
        }

        int l = Long.SIZE - bitShift;
        return switch (wordShift) {
            case 0 -> set(
                    (l0 >>> bitShift) | (l1 << l),
                    (l1 >>> bitShift) | (l2 << l),
                    (l2 >>> bitShift) | (l3 << l),
                    l3 >>> bitShift,
                    false
            );
            case 1 -> set(
                    (l1 >>> bitShift) | (l2 << l),
                    (l2 >>> bitShift) | (l3 << l),
                    l3 >>> bitShift,
                    0,
                    false
            );
            case 2 -> set(
                    (l2 >>> bitShift) | (l3 << l),
                    l3 >>> bitShift,
                    0,
                    0,
                    false
            );
            case 3 -> set(l3 >>> bitShift, 0, 0, 0, false);
            default -> set(0, 0, 0, 0, false);
        };
    }

    public Uint256 shiftRightOne() {
        if (isZero()) {
            return clearOverflow();
        }
        return set((l0 >>> 1) | (l1 << 63), (l1 >>> 1) | (l2 << 63), (l2 >>> 1) | (l3 << 63), l3 >>> 1, false);
    }

    public int bitLength() {
        if (l3 != 0) {
            return 192 + (Long.SIZE - Long.numberOfLeadingZeros(l3));
        }
        if (l2 != 0) {
            return 128 + (Long.SIZE - Long.numberOfLeadingZeros(l2));
        }
        if (l1 != 0) {
            return 64 + (Long.SIZE - Long.numberOfLeadingZeros(l1));
        }
        if (l0 != 0) {
            return Long.SIZE - Long.numberOfLeadingZeros(l0);
        }
        return 0;
    }

    public boolean testBit(int bitIndex) {
        if (bitIndex < 0 || bitIndex >= BIT_SIZE) {
            throw new GmSSLException("uint256 bit index out of range");
        }
        return (limb(bitIndex >>> 6) & (1L << (bitIndex & 63))) != 0;
    }

    @Override
    public int compareTo(Uint256 other) {
        checkOther(other);

        return compareTo(other.l0, other.l1, other.l2, other.l3);
    }

    public int compareTo(long l0, long l1, long l2, long l3) {
        return Uint256Core.cmp(this.l0, this.l1, this.l2, this.l3, l0, l1, l2, l3);
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }
        if (!(obj instanceof Uint256 other)) {
            return false;
        }
        return l0 == other.l0 && l1 == other.l1 && l2 == other.l2 && l3 == other.l3;
    }

    @Override
    public int hashCode() {
        int result = Long.hashCode(l0);
        result = 31 * result + Long.hashCode(l1);
        result = 31 * result + Long.hashCode(l2);
        result = 31 * result + Long.hashCode(l3);
        return result;
    }

    @Override
    public String toString() {
        return toHex();
    }

    private Uint256 setBit(int bitIndex) {
        if (bitIndex < 0 || bitIndex >= BIT_SIZE) {
            throw new GmSSLException("uint256 bit index out of range");
        }

        long mask = 1L << (bitIndex & 63);
        return switch (bitIndex >>> 6) {
            case 0 -> set(l0 | mask, l1, l2, l3, false);
            case 1 -> set(l0, l1 | mask, l2, l3, false);
            case 2 -> set(l0, l1, l2 | mask, l3, false);
            case 3 -> set(l0, l1, l2, l3 | mask, false);
            default -> throw new GmSSLException("uint256 bit index out of range");
        };
    }

    private Uint256 set(long l0, long l1, long l2, long l3, boolean overflow) {
        this.l0 = l0;
        this.l1 = l1;
        this.l2 = l2;
        this.l3 = l3;
        this.overflow = overflow;
        return this;
    }

    private static void checkOther(Uint256 other) {
        if (other == null) {
            throw new GmSSLException("Null uint256 value");
        }
    }

    private static void checkDraft(Uint256Draft draft) {
        if (draft == null) {
            throw new GmSSLException("Null uint256 draft");
        }
    }

    private static void checkLimbs(long[] limbs, int offset, int length) {
        if (limbs == null || offset < 0 || length < 0 || offset > limbs.length - length) {
            throw new GmSSLException("Invalid uint256 limbs");
        }
    }
}
