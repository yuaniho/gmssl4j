package org.yuaniho.sm9.math;

import org.yuaniho.crypto.math.GenericPrimeModOps;
import org.yuaniho.crypto.math.ModDraft;
import org.yuaniho.crypto.math.PrimeMod;
import org.yuaniho.crypto.math.PrimeModOps;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.crypto.math.Uint256Core;
import org.yuaniho.crypto.math.Uint512;
import org.yuaniho.sm9.base.Sm9Constants;

public final class Sm9PrimeMod implements PrimeModOps {
    private static final long P0 = 0xe56f9b27e351457dL;
    private static final long P1 = 0x21f2934b1a7aeedbL;
    private static final long P2 = 0xd603ab4ff58ec745L;
    private static final long P3 = 0xb640000002a3a6f1L;

    private static final long NEG_P0 = 0x1a9064d81caeba83L;
    private static final long NEG_P1 = 0xde0d6cb4e5851124L;
    private static final long NEG_P2 = 0x29fc54b00a7138baL;
    private static final long NEG_P3 = 0x49bffffffd5c590eL;

    private final PrimeMod generic = PrimeMod.of(new GenericPrimeModOps(Sm9Constants.P_UINT));

    @Override
    public Uint256 modulus() {
        return Sm9Constants.P_UINT.copy();
    }

    @Override
    public Uint256 normalize(Uint256 x) {
        checkValue(x);
        return normalizeInPlace(x);
    }

    @Override
    public Uint256 normalize(Uint256 x, ModDraft draft) {
        checkValue(x);
        checkDraft(draft);
        return normalizeInPlace(x);
    }

    @Override
    public Uint256 normalize(Uint256 x, Uint256 out, ModDraft draft) {
        checkValue(x);
        checkValue(out);
        checkDraft(draft);
        out.set(x);
        return normalizeInPlace(out);
    }

    @Override
    public Uint256 add(Uint256 x, Uint256 y) {
        return add(x, y, x, new ModDraft());
    }

    @Override
    public Uint256 add(Uint256 x, Uint256 y, ModDraft draft) {
        return add(x, y, x, draft);
    }

    @Override
    public Uint256 add(Uint256 x, Uint256 y, Uint256 out, ModDraft draft) {
        checkValue(x);
        checkValue(y);
        checkValue(out);
        checkDraft(draft);

        Uint256 a = x;
        Uint256 b = y;
        if (gteP(x) || x.isOverflow()) {
            a = Uint256.zero().set(x);
            normalizeInPlace(a);
        }
        if (gteP(y) || y.isOverflow()) {
            b = Uint256.zero().set(y);
            normalizeInPlace(b);
        }

        long c = Uint256Core.add(out,
                a.limb(0), a.limb(1), a.limb(2), a.limb(3),
                b.limb(0), b.limb(1), b.limb(2), b.limb(3));
        if (c != 0) {
            addNegP(out);
        } else if (gteP(out)) {
            subP(out);
        }
        return out.clearOverflow();
    }

    @Override
    public Uint256 subtract(Uint256 x, Uint256 y) {
        return subtract(x, y, x, new ModDraft());
    }

    @Override
    public Uint256 subtract(Uint256 x, Uint256 y, ModDraft draft) {
        return subtract(x, y, x, draft);
    }

    @Override
    public Uint256 subtract(Uint256 x, Uint256 y, Uint256 out, ModDraft draft) {
        checkValue(x);
        checkValue(y);
        checkValue(out);
        checkDraft(draft);

        Uint256 a = x;
        Uint256 b = y;
        if (gteP(x) || x.isOverflow()) {
            a = Uint256.zero().set(x);
            normalizeInPlace(a);
        }
        if (gteP(y) || y.isOverflow()) {
            b = Uint256.zero().set(y);
            normalizeInPlace(b);
        }

        long borrow = Uint256Core.sub(out,
                a.limb(0), a.limb(1), a.limb(2), a.limb(3),
                b.limb(0), b.limb(1), b.limb(2), b.limb(3));
        if (borrow != 0) {
            subNegP(out);
        }
        return out.clearOverflow();
    }

    @Override
    public Uint256 negate(Uint256 x) {
        return negate(x, x, new ModDraft());
    }

    @Override
    public Uint256 negate(Uint256 x, ModDraft draft) {
        return negate(x, x, draft);
    }

    @Override
    public Uint256 negate(Uint256 x, Uint256 out, ModDraft draft) {
        checkValue(x);
        checkValue(out);
        checkDraft(draft);
        Uint256 a = x;
        if (gteP(x) || x.isOverflow()) {
            a = Uint256.zero().set(x);
            normalizeInPlace(a);
        }
        if (a.isZero()) {
            return out.clear();
        }
        Uint256Core.sub(out,
                P0, P1, P2, P3,
                a.limb(0), a.limb(1), a.limb(2), a.limb(3));
        return out.clearOverflow();
    }

    @Override
    public Uint256 multiply(Uint256 x, Uint256 y) {
        return multiply(x, y, Uint256.zero(), new ModDraft());
    }

    @Override
    public Uint256 multiply(Uint256 x, Uint256 y, Uint256 out, ModDraft draft) {
        checkValue(x);
        checkValue(y);
        checkValue(out);
        checkDraft(draft);
        Uint256 a = Sm9Montgomery.toMontgomery(normalizedCopy(x));
        Uint256 b = Sm9Montgomery.toMontgomery(normalizedCopy(y));
        return Sm9Montgomery.fromMontgomery(Sm9Montgomery.multiply(a, b), out);
    }

    @Override
    public Uint256 square(Uint256 x) {
        return square(x, Uint256.zero(), new ModDraft());
    }

    @Override
    public Uint256 square(Uint256 x, Uint256 out, ModDraft draft) {
        checkValue(x);
        checkValue(out);
        checkDraft(draft);
        Uint256 a = Sm9Montgomery.toMontgomery(normalizedCopy(x));
        return Sm9Montgomery.fromMontgomery(Sm9Montgomery.square(a), out);
    }

    @Override
    public Uint256 inverse(Uint256 x) {
        return generic.inverse(x);
    }

    @Override
    public Uint256 inverse(Uint256 x, Uint256 out, ModDraft draft) {
        return generic.inverse(x, out, draft);
    }

    @Override
    public Uint256 inverseEuclid(Uint256 x) {
        return generic.inverseEuclid(x);
    }

    @Override
    public Uint256 inverseEuclid(Uint256 x, Uint256 out, ModDraft draft) {
        return generic.inverseEuclid(x, out, draft);
    }

    @Override
    public Uint256 inverseBinaryGcd(Uint256 x) {
        return generic.inverseBinaryGcd(x);
    }

    @Override
    public Uint256 inverseBinaryGcd(Uint256 x, Uint256 out, ModDraft draft) {
        return generic.inverseBinaryGcd(x, out, draft);
    }

    @Override
    public Uint256 conditionalSubtractMod(Uint256 x, Uint256 out, ModDraft draft) {
        return generic.conditionalSubtractMod(x, out, draft);
    }

    @Override
    public Uint256 conditionalAddMod(Uint256 x, int mask, Uint256 out, ModDraft draft) {
        return generic.conditionalAddMod(x, mask, out, draft);
    }

    @Override
    public Uint256 pow(Uint256 x, Uint256 exponent) {
        return generic.pow(x, exponent);
    }

    @Override
    public Uint256 pow(Uint256 x, Uint256 exponent, Uint256 out, ModDraft draft) {
        return generic.pow(x, exponent, out, draft);
    }

    @Override
    public void batchInverse(Uint256[] values, Uint256[] out, ModDraft draft) {
        generic.batchInverse(values, out, draft);
    }

    @Override
    public void batchInverse(Uint256[] values, int offset, int length, Uint256[] out, int outOffset, ModDraft draft) {
        generic.batchInverse(values, offset, length, out, outOffset, draft);
    }

    @Override
    public Uint256 reduce(Uint512 x) {
        return generic.reduce(x);
    }

    @Override
    public Uint256 reduce(Uint512 x, Uint256 out, ModDraft draft) {
        return generic.reduce(x, out, draft);
    }

    @Override
    public boolean modSqrt(Uint256 x, Uint256 y, ModDraft draft) {
        return generic.modSqrt(x, y, draft);
    }

    private static Uint256 normalizeInPlace(Uint256 x) {
        if (x.isOverflow()) {
            x.clearOverflow();
            addNegP(x);
        }
        if (gteP(x)) {
            subP(x);
        }
        return x.clearOverflow();
    }

    private static Uint256 normalizedCopy(Uint256 x) {
        Uint256 out = x.copy().clearOverflow();
        return normalizeInPlace(out);
    }

    private static boolean gteP(Uint256 x) {
        return Uint256Core.cmp(x.limb(0), x.limb(1), x.limb(2), x.limb(3), P0, P1, P2, P3) >= 0;
    }

    private static void subP(Uint256 x) {
        Uint256Core.sub(x, x.limb(0), x.limb(1), x.limb(2), x.limb(3), P0, P1, P2, P3);
    }

    private static void addNegP(Uint256 x) {
        long c = Uint256Core.add(x,
                x.limb(0), x.limb(1), x.limb(2), x.limb(3),
                NEG_P0, NEG_P1, NEG_P2, NEG_P3);
        if (c != 0 || gteP(x)) {
            subP(x);
        }
    }

    private static void subNegP(Uint256 x) {
        Uint256Core.sub(x,
                x.limb(0), x.limb(1), x.limb(2), x.limb(3),
                NEG_P0, NEG_P1, NEG_P2, NEG_P3);
    }

    private static void checkValue(Uint256 value) {
        if (value == null) {
            throw new IllegalArgumentException("Null SM9 uint256 value");
        }
    }

    private static void checkDraft(ModDraft draft) {
        if (draft == null) {
            throw new IllegalArgumentException("Null SM9 mod draft");
        }
    }
}
