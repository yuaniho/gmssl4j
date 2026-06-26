package org.yuaniho.crypto.math;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.Hex;

import static org.yuaniho.core.Endian.*;

public final class Uint512 implements Comparable<Uint512> {
    public static final int BYTE_SIZE = 64;
    public static final int LIMB_SIZE = 8;
    public static final int BIT_SIZE = 512;

    public static final Uint512 ZERO = new Uint512(0, 0, 0, 0, 0, 0, 0, 0);

    private long l0;
    private long l1;
    private long l2;
    private long l3;
    private long l4;
    private long l5;
    private long l6;
    private long l7;

    public Uint512() {
        set(0, 0, 0, 0, 0, 0, 0, 0);
    }

    public Uint512(long l0, long l1, long l2, long l3, long l4, long l5, long l6, long l7) {
        set(l0, l1, l2, l3, l4, l5, l6, l7);
    }

    public static Uint512 of(long l0, long l1, long l2, long l3, long l4, long l5, long l6, long l7) {
        return new Uint512(l0, l1, l2, l3, l4, l5, l6, l7);
    }

    public static Uint512 zero() {
        return new Uint512();
    }

    public static Uint512 fromLimbsLE(long[] limbs) {
        if (limbs == null || limbs.length != LIMB_SIZE) {
            throw new GmSSLException("Invalid uint512 limbs");
        }
        return zero().setLimbsLE(limbs);
    }

    public static Uint512 fromBytes(byte[] input) {
        return fromBytes(input, 0);
    }

    public static Uint512 fromBytes(byte[] input, int offset) {
        Bytes.checkRange(input, offset, BYTE_SIZE);
        return zero().set(
                getLongBE(input, offset + 56),
                getLongBE(input, offset + 48),
                getLongBE(input, offset + 40),
                getLongBE(input, offset + 32),
                getLongBE(input, offset + 24),
                getLongBE(input, offset + 16),
                getLongBE(input, offset + 8),
                getLongBE(input, offset)
        );
    }

    public Uint512 set(Uint512 other) {
        if (other == null) {
            throw new GmSSLException("Null uint512 value");
        }
        return set(other.l0, other.l1, other.l2, other.l3, other.l4, other.l5, other.l6, other.l7);
    }

    public Uint512 set(long l0, long l1, long l2, long l3, long l4, long l5, long l6, long l7) {
        this.l0 = l0;
        this.l1 = l1;
        this.l2 = l2;
        this.l3 = l3;
        this.l4 = l4;
        this.l5 = l5;
        this.l6 = l6;
        this.l7 = l7;
        return this;
    }

    public Uint512 setLimbsLE(long[] limbs) {
        if (limbs == null || limbs.length != LIMB_SIZE) {
            throw new GmSSLException("Invalid uint512 limbs");
        }
        return set(limbs[0], limbs[1], limbs[2], limbs[3], limbs[4], limbs[5], limbs[6], limbs[7]);
    }

    public Uint512 setBytes(byte[] input) {
        return setBytes(input, 0);
    }

    public Uint512 setBytes(byte[] input, int offset) {
        Bytes.checkRange(input, offset, BYTE_SIZE);
        return set(
                getLongBE(input, offset + 56),
                getLongBE(input, offset + 48),
                getLongBE(input, offset + 40),
                getLongBE(input, offset + 32),
                getLongBE(input, offset + 24),
                getLongBE(input, offset + 16),
                getLongBE(input, offset + 8),
                getLongBE(input, offset)
        );
    }

    public Uint512 clear() {
        return set(0, 0, 0, 0, 0, 0, 0, 0);
    }

    public Uint512 copy() {
        return new Uint512(l0, l1, l2, l3, l4, l5, l6, l7);
    }

    public byte[] toBytes() {
        byte[] output = new byte[BYTE_SIZE];
        toBytes(output, 0);
        return output;
    }

    public void toBytes(byte[] output, int offset) {
        Bytes.checkRange(output, offset, BYTE_SIZE);
        putLongBE(output, offset, l7);
        putLongBE(output, offset + 8, l6);
        putLongBE(output, offset + 16, l5);
        putLongBE(output, offset + 24, l4);
        putLongBE(output, offset + 32, l3);
        putLongBE(output, offset + 40, l2);
        putLongBE(output, offset + 48, l1);
        putLongBE(output, offset + 56, l0);
    }

    public String toHex() {
        return Hex.encode(toBytes());
    }

    public long limb(int index) {
        return switch (index) {
            case 0 -> l0;
            case 1 -> l1;
            case 2 -> l2;
            case 3 -> l3;
            case 4 -> l4;
            case 5 -> l5;
            case 6 -> l6;
            case 7 -> l7;
            default -> throw new GmSSLException("uint512 limb index out of range");
        };
    }

    public long[] toLimbsLE() {
        return new long[]{l0, l1, l2, l3, l4, l5, l6, l7};
    }

    public Uint256 low() {
        return Uint256.of(l0, l1, l2, l3);
    }

    public Uint256 high() {
        return Uint256.of(l4, l5, l6, l7);
    }

    public boolean highIsZero() {
        return (l4 | l5 | l6 | l7) == 0;
    }

    public Uint256 lowTo(Uint256 out) {
        if (out == null) {
            throw new GmSSLException("Null uint256 value");
        }
        return out.set(l0, l1, l2, l3);
    }

    public Uint256 highTo(Uint256 out) {
        if (out == null) {
            throw new GmSSLException("Null uint256 value");
        }
        return out.set(l4, l5, l6, l7);
    }

    public boolean isZero() {
        return (l0 | l1 | l2 | l3 | l4 | l5 | l6 | l7) == 0;
    }

    @Override
    public int compareTo(Uint512 other) {
        if (other == null) {
            throw new GmSSLException("Null uint512 value");
        }

        int c = Long.compareUnsigned(l7, other.l7);
        if (c != 0) {
            return c;
        }
        c = Long.compareUnsigned(l6, other.l6);
        if (c != 0) {
            return c;
        }
        c = Long.compareUnsigned(l5, other.l5);
        if (c != 0) {
            return c;
        }
        c = Long.compareUnsigned(l4, other.l4);
        if (c != 0) {
            return c;
        }
        c = Long.compareUnsigned(l3, other.l3);
        if (c != 0) {
            return c;
        }
        c = Long.compareUnsigned(l2, other.l2);
        if (c != 0) {
            return c;
        }
        c = Long.compareUnsigned(l1, other.l1);
        if (c != 0) {
            return c;
        }
        return Long.compareUnsigned(l0, other.l0);
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }
        if (!(obj instanceof Uint512 other)) {
            return false;
        }
        return l0 == other.l0 && l1 == other.l1 && l2 == other.l2 && l3 == other.l3
                && l4 == other.l4 && l5 == other.l5 && l6 == other.l6 && l7 == other.l7;
    }

    @Override
    public int hashCode() {
        int result = Long.hashCode(l0);
        result = 31 * result + Long.hashCode(l1);
        result = 31 * result + Long.hashCode(l2);
        result = 31 * result + Long.hashCode(l3);
        result = 31 * result + Long.hashCode(l4);
        result = 31 * result + Long.hashCode(l5);
        result = 31 * result + Long.hashCode(l6);
        result = 31 * result + Long.hashCode(l7);
        return result;
    }

    @Override
    public String toString() {
        return toHex();
    }
}
