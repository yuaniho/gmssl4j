package org.yuaniho.crypto.math;

public final class FieldMod {
    private final PrimeMod mod;

    public FieldMod(Uint256 modulus) {
        this.mod = PrimeMod.of(modulus);
    }

    public static FieldMod of(Uint256 modulus) {
        return new FieldMod(modulus);
    }

    public Uint256 modulus() {
        return mod.modulus();
    }

    public Uint256 normalize(Uint256 value) {
        return mod.normalize(value);
    }

    public Uint256 normalize(Uint256 value, Uint256 out, ModDraft draft) {
        return mod.normalize(value, out, draft);
    }

    public Uint256 add(Uint256 left, Uint256 right) {
        return mod.add(left, right);
    }

    public Uint256 add(Uint256 left, Uint256 right, Uint256 out, ModDraft draft) {
        return mod.add(left, right, out, draft);
    }

    public Uint256 subtract(Uint256 left, Uint256 right) {
        return mod.subtract(left, right);
    }

    public Uint256 subtract(Uint256 left, Uint256 right, Uint256 out, ModDraft draft) {
        return mod.subtract(left, right, out, draft);
    }

    public Uint256 negate(Uint256 value) {
        return mod.negate(value);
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

    public Uint256 inverseEuclid(Uint256 value, Uint256 out, ModDraft draft) {
        return mod.inverseEuclid(value, out, draft);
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

    public void batchInverse(Uint256[] values, Uint256[] out, ModDraft draft) {
        mod.batchInverse(values, out, draft);
    }
}
