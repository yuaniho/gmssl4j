package org.yuaniho.sm2.expand.share;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.SecureRandoms;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.math.LIRandom;
import org.yuaniho.crypto.math.ModDraft;
import org.yuaniho.crypto.math.OrderMod;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.sm2.key.Sm2PrivateKey;

import java.security.SecureRandom;

public class Sm2ShareKeyUtil {
    public static final int MAX_SHARES = 12;
    private static final int MAX_SPLIT_ATTEMPTS = 128;

    private Sm2ShareKeyUtil() {}

    public static Sm2ShareKey[] split(Sm2PrivateKey privateKey, int recoverCount, int totalCount) {
        return split(privateKey, recoverCount, totalCount, SecureRandoms.getDefault());
    }

    public static Sm2ShareKey[] split(
            Sm2PrivateKey privateKey,
            int recoverCount,
            int totalCount,
            SecureRandom random) {
        checkSplitInput(privateKey, recoverCount, totalCount, random);

        EcCurve curve = privateKey.curve();
        OrderMod n = curve.order();
        ModDraft draft = new ModDraft();
        Uint256[] coeffs = new Uint256[recoverCount];

        try {
            coeffs[0] = privateKey.value();
            for (int attempt = 0; attempt < MAX_SPLIT_ATTEMPTS; attempt++) {
                clearCoeffs(coeffs, 1);
                for (int i = 1; i < recoverCount; i++) {
                    coeffs[i] = LIRandom.nonZeroOrderElement(n, random);
                }

                Sm2ShareKey[] shares = trySplit(curve, coeffs, totalCount, draft);
                if (shares != null) {
                    return shares;
                }
            }
            throw new GmSSLException("Failed to split SM2 private key");
        } finally {
            clearCoeffs(coeffs, 0);
            draft.clear();
        }
    }

    public static Sm2PrivateKey recover(Sm2ShareKey... shares) {
        if (shares == null || shares.length == 0 || shares.length > MAX_SHARES) {
            throw new GmSSLException("Invalid SM2 share keys");
        }

        Sm2ShareKey first = shares[0];
        if (first == null) {
            throw new GmSSLException("Invalid SM2 share key");
        }

        EcCurve curve = first.privateKeyRef().curve();
        OrderMod n = curve.order();
        int totalCount = first.totalCount();
        boolean[] seen = new boolean[totalCount];
        ModDraft draft = new ModDraft();
        Uint256 secret = Uint256.zero();
        Uint256 delta = Uint256.zero();
        Uint256 numerator = Uint256.zero();
        Uint256 denominator = Uint256.zero();
        Uint256 xjValue = Uint256.zero();
        Uint256 term = Uint256.zero();

        try {
            for (Sm2ShareKey share : shares) {
                checkShare(share, curve, totalCount, seen);
            }

            for (int i = 0; i < shares.length; i++) {
                int xi = shares[i].index() + 1;
                numerator.set(Uint256.one());
                denominator.set(Uint256.one());

                for (int j = 0; j < shares.length; j++) {
                    if (i == j) {
                        continue;
                    }
                    int xj = shares[j].index() + 1;

                    setInt(xjValue, xj);
                    n.negate(xjValue, xjValue, draft);
                    n.multiply(numerator, xjValue, numerator, draft);

                    setInt(xjValue, Math.abs(xi - xj));
                    if (xi < xj) {
                        n.negate(xjValue, xjValue, draft);
                    }
                    n.multiply(denominator, xjValue, denominator, draft);
                }

                n.inverse(denominator, delta, draft);
                n.multiply(numerator, delta, delta, draft);

                term.set(shares[i].privateKeyRef().valueRef());
                n.multiply(term, delta, term, draft);
                n.add(secret, term, secret, draft);
            }

            if (secret.isZero()) {
                throw new GmSSLException("Invalid recovered SM2 private key");
            }
            return new Sm2PrivateKey(curve, secret);
        } finally {
            secret.clear();
            delta.clear();
            numerator.clear();
            denominator.clear();
            xjValue.clear();
            term.clear();
            draft.clear();
        }
    }

    private static Sm2ShareKey[] trySplit(EcCurve curve, Uint256[] coeffs, int totalCount, ModDraft draft) {
        Sm2ShareKey[] shares = new Sm2ShareKey[totalCount];
        Uint256 y = Uint256.zero();

        try {
            for (int i = 0; i < totalCount; i++) {
                eval(y, coeffs, i + 1, curve.order(), draft);
                if (y.isZero()) {
                    return null;
                }
                shares[i] = new Sm2ShareKey(new Sm2PrivateKey(curve, y), i, totalCount);
            }
            return shares;
        } finally {
            y.clear();
        }
    }

    private static void eval(Uint256 y, Uint256[] coeffs, int x, OrderMod n, ModDraft draft) {
        Uint256 xValue = Uint256.zero();

        try {
            setInt(xValue, x);
            y.clear();
            for (int i = coeffs.length - 1; i >= 0; i--) {
                n.multiply(y, xValue, y, draft);
                n.add(y, coeffs[i], y, draft);
            }
        } finally {
            xValue.clear();
        }
    }

    private static void checkSplitInput(
            Sm2PrivateKey privateKey,
            int recoverCount,
            int totalCount,
            SecureRandom random) {
        if (privateKey == null || random == null
                || totalCount <= 0 || totalCount > MAX_SHARES
                || recoverCount <= 0 || recoverCount > totalCount) {
            throw new GmSSLException("Invalid SM2 share key split input");
        }
    }

    private static void checkShare(Sm2ShareKey share, EcCurve curve, int totalCount, boolean[] seen) {
        if (share == null || share.totalCount() != totalCount
                || share.index() < 0 || share.index() >= totalCount
                || seen[share.index()]
                || share.privateKeyRef().curve() != curve) {
            throw new GmSSLException("Invalid SM2 share key");
        }
        seen[share.index()] = true;
    }

    private static void setInt(Uint256 out, int value) {
        if (value <= 0) {
            throw new GmSSLException("Invalid SM2 share index value");
        }
        out.set(value, 0, 0, 0);
    }

    private static void clearCoeffs(Uint256[] coeffs, int offset) {
        if (coeffs == null) {
            return;
        }
        for (int i = offset; i < coeffs.length; i++) {
            if (coeffs[i] != null) {
                coeffs[i].clear();
                coeffs[i] = null;
            }
        }
    }
}
