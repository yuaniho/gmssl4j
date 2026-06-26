package org.yuaniho.sm2.key;

import org.yuaniho.sm2.curve.Sm2Curve;
import org.yuaniho.sm2.curve.Sm2Precompute;
import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.ec.EcDraft;
import org.yuaniho.crypto.ec.EcPoint;
import org.yuaniho.crypto.ec.EcPointUtil;
import org.yuaniho.pkcs.SubjectPublicKeyInfo;
import org.yuaniho.pkcs.SubjectPublicKeyInfoView;

final class Sm2PublicKeyUtil {
    private Sm2PublicKeyUtil() {}

    static Sm2PublicKey publicKeyFromPrivate(Sm2PrivateKey privateKey) {
        if (privateKey == null) {
            throw new GmSSLException("Null SM2 private key");
        }

        return derivePublicKey(privateKey);
    }

    static Sm2PublicKey derivePublicKey(Sm2PrivateKey privateKey) {
        if (privateKey == null) {
            throw new GmSSLException("Null SM2 private key");
        }

        EcCurve curve = privateKey.curve();
        EcDraft draft = new EcDraft();
        EcPoint q = derivePublicPoint(privateKey, draft);

        try {
            return new Sm2PublicKey(curve, q);
        } finally {
            q.clear();
            draft.clear();
        }
    }

    static EcPoint derivePublicPoint(Sm2PrivateKey privateKey, EcDraft draft) {
        EcCurve curve = privateKey.curve();
        EcPoint q = EcPoint.infinity();

        Sm2Precompute.generatorMultiply(curve, privateKey.valueRef(), q, draft);

        return q;
    }

    static byte[] encodePublicKeyUncompressed(Sm2PublicKey publicKey) {
        if (publicKey == null) {
            throw new GmSSLException("Null SM2 public key");
        }

        return EcPointUtil.encodeUncompressed(publicKey.curve(), publicKey.pointRef());
    }

    static Sm2PublicKey decodePublicKeyUncompressed(byte[] encoded) {
        return decodePublicKeyUncompressed(Sm2Curve.curve(), encoded);
    }

    static Sm2PublicKey decodePublicKeyUncompressed(EcCurve curve, byte[] encoded) {
        if (encoded == null) {
            throw new GmSSLException("Null SM2 public key encoding");
        }

        return decodePublicKeyUncompressed(curve, new ByteSlice(encoded, 0, encoded.length));
    }

    static Sm2PublicKey decodePublicKeyUncompressed(EcCurve curve, ByteSlice encoded) {
        if (curve == null) {
            throw new GmSSLException("Null EC curve");
        }
        if (encoded == null) {
            throw new GmSSLException("Null SM2 public key encoding");
        }
        if (encoded.length() != Sm2Keys.UNCOMPRESSED_PUBLIC_KEY_SIZE) {
            throw new GmSSLException("Invalid SM2 public key length");
        }

        EcPoint point = EcPoint.infinity();
        EcPointUtil.decode(curve, encoded, point);
        return new Sm2PublicKey(curve, point);
    }

    static byte[] encodePublicKeyCompressed(Sm2PublicKey publicKey) {
        if (publicKey == null) {
            throw new GmSSLException("Null SM2 public key");
        }

        return EcPointUtil.encodeCompressed(publicKey.curve(), publicKey.pointRef());
    }

    static Sm2PublicKey decodePublicKeyCompressed(byte[] encoded) {
        return decodePublicKeyCompressed(Sm2Curve.curve(), encoded);
    }

    static Sm2PublicKey decodePublicKeyCompressed(EcCurve curve, byte[] encoded) {
        if (curve == null) {
            throw new GmSSLException("Null EC curve");
        }
        if (encoded == null) {
            throw new GmSSLException("Null SM2 compressed public key encoding");
        }
        if (encoded.length != EcPointUtil.COMPRESSED_SIZE) {
            throw new GmSSLException("Invalid SM2 compressed public key length");
        }

        EcPoint point = EcPoint.infinity();
        EcPointUtil.decodeCompressed(curve, encoded, point);

        return new Sm2PublicKey(curve, point);
    }

    static int encodedPublicKeyX509Size(Sm2PublicKey publicKey) {
        if (publicKey == null) {
            throw new GmSSLException("Null SM2 public key");
        }

        return SubjectPublicKeyInfo.encodedSize(
                Sm2Keys.sm2EcAlgorithmIdentifier(),
                Sm2Keys.UNCOMPRESSED_PUBLIC_KEY_SIZE);
    }

    static byte[] encodePublicKeyX509(Sm2PublicKey publicKey) {
        int size = encodedPublicKeyX509Size(publicKey);
        byte[] output = new byte[size];

        encodePublicKeyX509(publicKey, output, 0);

        return output;
    }

    static int encodePublicKeyX509(
            Sm2PublicKey publicKey,
            byte[] output,
            int offset) {
        if (publicKey == null) {
            throw new GmSSLException("Null SM2 public key");
        }

        int size = encodedPublicKeyX509Size(publicKey);
        Bytes.checkRange(output, offset, size);

        ByteWriter out = new ByteWriter(output, offset, size);
        SubjectPublicKeyInfo.writePrefix(
                Sm2Keys.sm2EcAlgorithmIdentifier(),
                Sm2Keys.UNCOMPRESSED_PUBLIC_KEY_SIZE,
                out);
        EcPointUtil.encodeUncompressed(
                publicKey.curve(),
                publicKey.pointRef(),
                output,
                out.position());

        return size;
    }

    static Sm2PublicKey decodePublicKeyX509(byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null SM2 X.509 public key encoding");
        }

        return decodePublicKeyX509(input, 0, input.length);
    }

    static Sm2PublicKey decodePublicKeyX509(byte[] input, int offset, int length) {
        Bytes.checkRange(input, offset, length);

        ByteReader in = new ByteReader(input, offset, length);
        SubjectPublicKeyInfoView spki = SubjectPublicKeyInfo.readView(in);
        in.requireFullyRead();

        Sm2Keys.requireSm2EcAlgorithmIdentifier(spki.algorithm(), "public key");

        return decodePublicKeyUncompressed(Sm2Curve.curve(), spki.subjectPublicKey());
    }

    static boolean samePublicKey(EcPoint a, EcPoint b) {
        return a.x().equals(b.x()) && a.y().equals(b.y());
    }
}
