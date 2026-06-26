package org.yuaniho.sm9.math;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.math.Uint256;

public final class Sm9Pairing {
    private static final Uint256 FINAL_EXP_A2 = uint256("d8000000019062ed0000b98b0cb27659");
    private static final Uint256 FINAL_EXP_A3 = uint256("2400000000215d941");
    private static final byte[] SIX_U_PLUS_2_NAF = {
            0, -1, 0, 0, 0, 0, 1, 0, 1, 0, 0, -1, 0, -1, 0, 0,
            0, -1, 0, -1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0,
            0, 1
    };

    private Sm9Pairing() {}

    public static Fp12 pair(G2Point q, G1Point p) {
        return finalExponent(millerLoop(q, p));
    }

    public static Fp12 pairProduct(G2Point q1, G1Point p1, G2Point q2, G1Point p2) {
        return finalExponent(millerLoopProduct(q1, p1, q2, p2));
    }

    static Fp12 millerLoop(G2Point q, G1Point p) {
        if (q == null || p == null) {
            throw new GmSSLException("Null SM9 pairing input");
        }
        if (q.isInfinity() || p.isInfinity()) {
            throw new GmSSLException("SM9 pairing input must not be infinity");
        }

        G2Point qAffine = q.toAffine();
        G2Point t = qAffine;
        Sm9G1Affine pAffine = new Sm9G1Affine(p.x(), p.y());
        G2Point qNeg = qAffine.negate();
        Sm9PairingPrecomp pre = precompute(qAffine, pAffine);
        Fp12 r = Fp12.ONE;
        Sm9LineResult line = new Sm9LineResult();

        for (int i = SIX_U_PLUS_2_NAF.length - 1; i > 0; i--) {
            r = r.square();
            evalTangent(t, pAffine, line);
            t = line.point;
            r = r.multiplyLine(line.l0, line.l1, line.l2);

            byte bit = SIX_U_PLUS_2_NAF[i - 1];
            if (bit == 1) {
                evalLine(t, qAffine, pAffine, pre, line);
                t = line.point;
                r = r.multiplyLine(line.l0, line.l1, line.l2);
            } else if (bit == -1) {
                evalLine(t, qNeg, pAffine, pre, line);
                t = line.point;
                r = r.multiplyLine(line.l0, line.l1, line.l2);
            }
        }

        G2Point q1 = qAffine.pi1();
        G2Point q2 = qAffine.negPi2();

        evalLineNoPre(t, q1, pAffine, line);
        t = line.point;
        r = r.multiplyLine(line.l0, line.l1, line.l2);

        evalLineNoPre(t, q2, pAffine, line);
        r = r.multiplyLine(line.l0, line.l1, line.l2);

        return r;
    }

    static Fp12 millerLoopProduct(G2Point q1, G1Point p1, G2Point q2, G1Point p2) {
        if (q1 == null || p1 == null || q2 == null || p2 == null) {
            throw new GmSSLException("Null SM9 pairing product input");
        }
        if (q1.isInfinity() || p1.isInfinity() || q2.isInfinity() || p2.isInfinity()) {
            throw new GmSSLException("SM9 pairing product input must not be infinity");
        }

        G2Point q1Affine = q1.toAffine();
        G2Point q2Affine = q2.toAffine();
        G2Point t1 = q1Affine;
        G2Point t2 = q2Affine;
        Sm9G1Affine p1Affine = new Sm9G1Affine(p1.x(), p1.y());
        Sm9G1Affine p2Affine = new Sm9G1Affine(p2.x(), p2.y());
        G2Point q1Neg = q1Affine.negate();
        G2Point q2Neg = q2Affine.negate();
        Sm9PairingPrecomp pre1 = precompute(q1Affine, p1Affine);
        Sm9PairingPrecomp pre2 = precompute(q2Affine, p2Affine);
        Fp12 r = Fp12.ONE;
        Sm9LineResult line1 = new Sm9LineResult();
        Sm9LineResult line2 = new Sm9LineResult();

        for (int i = SIX_U_PLUS_2_NAF.length - 1; i > 0; i--) {
            r = r.square();

            evalTangent(t1, p1Affine, line1);
            t1 = line1.point;
            r = r.multiplyLine(line1.l0, line1.l1, line1.l2);

            evalTangent(t2, p2Affine, line2);
            t2 = line2.point;
            r = r.multiplyLine(line2.l0, line2.l1, line2.l2);

            byte bit = SIX_U_PLUS_2_NAF[i - 1];
            if (bit == 1) {
                evalLine(t1, q1Affine, p1Affine, pre1, line1);
                t1 = line1.point;
                r = r.multiplyLine(line1.l0, line1.l1, line1.l2);

                evalLine(t2, q2Affine, p2Affine, pre2, line2);
                t2 = line2.point;
                r = r.multiplyLine(line2.l0, line2.l1, line2.l2);
            } else if (bit == -1) {
                evalLine(t1, q1Neg, p1Affine, pre1, line1);
                t1 = line1.point;
                r = r.multiplyLine(line1.l0, line1.l1, line1.l2);

                evalLine(t2, q2Neg, p2Affine, pre2, line2);
                t2 = line2.point;
                r = r.multiplyLine(line2.l0, line2.l1, line2.l2);
            }
        }

        G2Point q1Pi1 = q1Affine.pi1();
        G2Point q1Pi2 = q1Affine.negPi2();
        G2Point q2Pi1 = q2Affine.pi1();
        G2Point q2Pi2 = q2Affine.negPi2();

        evalLineNoPre(t1, q1Pi1, p1Affine, line1);
        t1 = line1.point;
        r = r.multiplyLine(line1.l0, line1.l1, line1.l2);
        evalLineNoPre(t2, q2Pi1, p2Affine, line2);
        t2 = line2.point;
        r = r.multiplyLine(line2.l0, line2.l1, line2.l2);

        evalLineNoPre(t1, q1Pi2, p1Affine, line1);
        r = r.multiplyLine(line1.l0, line1.l1, line1.l2);
        evalLineNoPre(t2, q2Pi2, p2Affine, line2);
        r = r.multiplyLine(line2.l0, line2.l1, line2.l2);

        return r;
    }

    static Fp12 finalExponent(Fp12 value) {
        if (value == null) {
            throw new GmSSLException("Null SM9 final exponent input");
        }
        Fp12 t0 = value.frobenius6();
        Fp12 t1 = value.inverse();
        t0 = t0.multiply(t1);
        t1 = t0.frobenius2();
        t0 = t0.multiply(t1);
        return finalExponentHardPart(t0);
    }

    private static Fp12 finalExponentHardPart(Fp12 f) {
        Fp12 t0 = f.powSlidingWindow(FINAL_EXP_A3, 3);
        t0 = t0.frobenius6();
        Fp12 t1 = t0.frobenius();
        t1 = t0.multiply(t1);

        t0 = t0.multiply(t1);
        Fp12 t2 = f.frobenius();
        Fp12 t3 = t2.multiply(f);
        t3 = t3.pow9();

        t0 = t0.multiply(t3);
        t3 = f.square().square();
        t0 = t0.multiply(t3);
        t2 = t2.square();
        t2 = t2.multiply(t1);
        t1 = f.frobenius2();
        t1 = t1.multiply(t2);

        t2 = t1.powSlidingWindow(FINAL_EXP_A2, 4);
        t0 = t2.multiply(t0);
        t1 = f.frobenius3();
        return t1.multiply(t0);
    }

    private static Sm9PairingPrecomp precompute(G2Point q, Sm9G1Affine p) {
        Fp2 p0 = q.yProjective().square();
        Fp2 p4 = q.xProjective().multiply(q.zProjective()).doubleValue();
        Fp2 p1 = q.zProjective().square().multiply(q.zProjective());
        Fp2 p2 = p1.multiply(p.y).doubleValue();
        Fp2 p3 = p1.multiply(p.x).doubleValue().negate();
        return new Sm9PairingPrecomp(p0, p1, p2, p3, p4);
    }

    private static void evalTangent(G2Point p, Sm9G1Affine q, Sm9LineResult out) {
        Fp2 x1 = p.xProjective();
        Fp2 y1 = p.yProjective();
        Fp2 z1 = p.zProjective();

        Fp2 t1 = z1.square();
        Fp2 a = x1.square();
        Fp2 b = y1.square();
        Fp2 c = b.square();
        Fp2 d = x1.add(b).square().subtract(a).subtract(c).doubleValue();
        Fp2 z3 = y1.add(z1).square().subtract(b).subtract(t1);
        Fp2 l0 = b.doubleValue().doubleValue().add(a);
        a = a.triple();
        b = a.square();
        Fp2 x3 = b.subtract(d.doubleValue());
        l0 = l0.add(b);
        Fp2 y3 = d.subtract(x3).multiply(a);
        c = c.doubleValue().doubleValue().doubleValue();
        y3 = y3.subtract(c);
        Fp2 l2 = z3.multiply(t1).doubleValue();
        Fp2 l1 = a.multiply(t1).doubleValue().negate();
        a = x1.add(a).square();
        l0 = a.subtract(l0);
        l1 = l1.multiply(q.x);
        l2 = l2.multiply(q.y);

        out.set(new G2Point(x3, y3, z3), l0, l1, l2);
    }

    private static void evalLineNoPre(G2Point p, G2Point t, Sm9G1Affine q, Sm9LineResult out) {
        Sm9PairingPrecomp pre = precompute(t, q);
        evalLine(p, t, q, pre, out);
    }

    private static void evalLine(G2Point p, G2Point t, Sm9G1Affine q, Sm9PairingPrecomp pre, Sm9LineResult out) {
        Fp2 x1 = p.xProjective();
        Fp2 y1 = p.yProjective();
        Fp2 z1 = p.zProjective();
        Fp2 x2 = t.xProjective();
        Fp2 y2 = t.yProjective();
        Fp2 z2 = t.zProjective();

        Fp2 t1 = z1.square();
        Fp2 t2 = z2.square();
        Fp2 z3 = z1.add(z2).square().subtract(t1).subtract(t2);
        Fp2 a = x1.multiply(t2);
        Fp2 b = x2.multiply(t1);
        Fp2 c = y1.multiply(pre.p1).doubleValue();
        Fp2 d = y2.add(z1).square().subtract(pre.p0).subtract(t1).multiply(t1);
        b = b.subtract(a);
        z3 = z3.multiply(b);
        t1 = b.doubleValue().square();
        Fp2 x3 = b.multiply(t1);
        Fp2 y3 = c.multiply(x3);
        a = a.multiply(t1);
        b = d.subtract(c);
        t2 = a.doubleValue();
        x3 = x3.add(t2);
        t2 = b.square();
        x3 = t2.subtract(x3);
        t2 = a.subtract(x3);
        t2 = t2.multiply(b);
        y3 = t2.subtract(y3);

        Fp2 l2 = z3.multiply(pre.p2);
        Fp2 l1 = b.multiply(pre.p3);
        b = b.multiply(pre.p4);
        Fp2 l0 = y2.multiply(z3).doubleValue();
        l0 = b.subtract(l0);

        out.set(new G2Point(x3, y3, z3), l0, l1, l2);
    }

    private static Uint256 uint256(String hex) {
        return Uint256.fromHex("0".repeat(Uint256.BYTE_SIZE * 2 - hex.length()) + hex);
    }

}
