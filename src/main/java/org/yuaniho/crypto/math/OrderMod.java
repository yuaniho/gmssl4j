package org.yuaniho.crypto.math;

public final class OrderMod {
    private final PrimeMod mod;

    public OrderMod(Uint256 order) {
        this.mod = new PrimeMod(order);
    }

    public static OrderMod of(Uint256 order) {
        return new OrderMod(order);
    }

    public Uint256 order() {
        return mod.modulus();
    }

    public Uint256 normalize(Uint256 value) {
        return mod.normalize(value);
    }

    public Uint256 normalize(Uint256 value, ModDraft draft) {
        return mod.normalize(value, draft);
    }

    public Uint256 normalize(Uint256 value, Uint256 out, ModDraft draft) {
        return mod.normalize(value, out, draft);
    }

    public Uint256 add(Uint256 left, Uint256 right) {
        return mod.add(left, right);
    }

    public Uint256 add(Uint256 left, Uint256 right, ModDraft draft) {
        return mod.add(left, right, draft);
    }

    public Uint256 add(Uint256 left, Uint256 right, Uint256 out, ModDraft draft) {
        return mod.add(left, right, out, draft);
    }

    public Uint256 subtract(Uint256 left, Uint256 right) {
        return mod.subtract(left, right);
    }

    public Uint256 subtract(Uint256 left, Uint256 right, ModDraft draft) {
        return mod.subtract(left, right, draft);
    }

    public Uint256 subtract(Uint256 left, Uint256 right, Uint256 out, ModDraft draft) {
        return mod.subtract(left, right, out, draft);
    }

    public Uint256 negate(Uint256 value) {
        return mod.negate(value);
    }

    public Uint256 negate(Uint256 value, ModDraft draft) {
        return mod.negate(value, draft);
    }

    public Uint256 negate(Uint256 value, Uint256 out, ModDraft draft) {
        return mod.negate(value, out, draft);
    }

    public Uint256 multiply(Uint256 left, Uint256 right) {
        return mod.multiply(left, right);
    }

    public Uint256 multiply(Uint256 left, Uint256 right, Uint256 out, ModDraft draft) {
        return mod.multiply(left, right, out, draft);
    }

    public Uint256 square(Uint256 value) {
        return mod.square(value);
    }

    public Uint256 square(Uint256 value, Uint256 out, ModDraft draft) {
        return mod.square(value, out, draft);
    }

    public Uint256 inverse(Uint256 value) {
        return mod.inverse(value);
    }

    public Uint256 inverse(Uint256 value, Uint256 out, ModDraft draft) {
        return mod.inverse(value, out, draft);
    }

    public Uint256 inverseEuclid(Uint256 value) {
        return mod.inverseEuclid(value);
    }

    public Uint256 inverseEuclid(Uint256 value, Uint256 out, ModDraft draft) {
        return mod.inverseEuclid(value, out, draft);
    }

    public Uint256 inverseBinaryGcd(Uint256 value) {
        return mod.inverseBinaryGcd(value);
    }

    public Uint256 inverseBinaryGcd(Uint256 value, Uint256 out, ModDraft draft) {
        return mod.inverseBinaryGcd(value, out, draft);
    }

    public Uint256 conditionalSubtractMod(Uint256 value, Uint256 out, ModDraft draft) {
        return mod.conditionalSubtractMod(value, out, draft);
    }

    public Uint256 conditionalAddMod(Uint256 value, int mask, Uint256 out, ModDraft draft) {
        return mod.conditionalAddMod(value, mask, out, draft);
    }

    public Uint256 pow(Uint256 value, Uint256 exponent) {
        return mod.pow(value, exponent);
    }

    public Uint256 pow(Uint256 value, Uint256 exponent, Uint256 out, ModDraft draft) {
        return mod.pow(value, exponent, out, draft);
    }

    public void batchInverse(Uint256[] values, Uint256[] out, ModDraft draft) {
        mod.batchInverse(values, out, draft);
    }

    public void batchInverse(Uint256[] values, int offset, int length, Uint256[] out, int outOffset, ModDraft draft) {
        mod.batchInverse(values, offset, length, out, outOffset, draft);
    }

    public Uint256 reduce(Uint512 value) {
        return mod.reduce(value);
    }

    public Uint256 reduce(Uint512 value, Uint256 out, ModDraft draft) {
        return mod.reduce(value, out, draft);
    }
}
