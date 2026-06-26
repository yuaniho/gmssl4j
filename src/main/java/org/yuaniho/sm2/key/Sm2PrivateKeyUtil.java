package org.yuaniho.sm2.key;

import org.yuaniho.sm2.curve.Sm2Curve;
import org.yuaniho.asn1.Asn1ObjectIdentifier;
import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.ec.EcDraft;
import org.yuaniho.crypto.ec.EcMath;
import org.yuaniho.crypto.ec.EcPoint;
import org.yuaniho.crypto.ec.EcPointUtil;
import org.yuaniho.crypto.math.LIRandom;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.pkcs.EcPrivateKeyInfo;
import org.yuaniho.pkcs.EcPrivateKeyInfoView;
import org.yuaniho.pkcs.PrivateKeyInfo;
import org.yuaniho.pkcs.PrivateKeyInfoView;
import org.yuaniho.tag.ObjectIdentifierTag;

import java.security.KeyPair;
import java.security.SecureRandom;

final class Sm2PrivateKeyUtil {
    private Sm2PrivateKeyUtil() {}

    static Sm2PrivateKey generatePrivateKey(EcCurve curve, SecureRandom random) {
        checkCurve(curve);
        checkRandom(random);

        Uint256 d = LIRandom.nonZeroOrderElement(curve.order(), Uint256.zero(), random);
        return new Sm2PrivateKey(curve, d);
    }

    static KeyPair generateKeyPair(EcCurve curve, SecureRandom random) {
        Sm2PrivateKey privateKey = generatePrivateKey(curve, random);
        Sm2PublicKey publicKey = Sm2PublicKeyUtil.publicKeyFromPrivate(privateKey);

        return new KeyPair(publicKey, privateKey);
    }

    static byte[] encodePrivateKeyRaw(Sm2PrivateKey privateKey) {
        if (privateKey == null) {
            throw new GmSSLException("Null SM2 private key");
        }

        return privateKey.valueRef().toBytes();
    }

    static Sm2PrivateKey decodePrivateKeyRaw(byte[] encoded) {
        return decodePrivateKeyRaw(Sm2Curve.curve(), encoded);
    }

    static Sm2PrivateKey decodePrivateKeyRaw(EcCurve curve, byte[] encoded) {
        if (encoded == null) {
            throw new GmSSLException("Null SM2 private key encoding");
        }

        return decodePrivateKeyRaw(curve, new ByteSlice(encoded, 0, encoded.length));
    }

    static Sm2PrivateKey decodePrivateKeyRaw(EcCurve curve, ByteSlice encoded) {
        if (curve == null) {
            throw new GmSSLException("Null EC curve");
        }
        if (encoded == null) {
            throw new GmSSLException("Null SM2 private key encoding");
        }
        if (encoded.length() != Uint256.BYTE_SIZE) {
            throw new GmSSLException("Invalid SM2 private key length");
        }

        Uint256 d = Uint256.fromBytes(encoded.data(), encoded.offset());

        try {
            return new Sm2PrivateKey(curve, d);
        } finally {
            d.clear();
        }
    }

    static int encodedPrivateKeyPkcs8Size(Sm2PrivateKey privateKey) {
        return encodedPrivateKeyPkcs8Size(privateKey, false);
    }

    static int encodedPrivateKeyPkcs8Size(
            Sm2PrivateKey privateKey,
            boolean includeParameters) {
        if (privateKey == null) {
            throw new GmSSLException("Null SM2 private key");
        }

        int ecPrivateKeyLen = encodedEcPrivateKeySize(privateKey, includeParameters);

        return PrivateKeyInfo.encodedSize(
                PrivateKeyInfo.VERSION_V1,
                Sm2Keys.sm2EcAlgorithmIdentifier(),
                ecPrivateKeyLen);
    }

    static int encodePrivateKeyPkcs8(
            Sm2PrivateKey privateKey,
            byte[] output,
            int offset) {
        return encodePrivateKeyPkcs8(privateKey, output, offset, false);
    }

    static int encodePrivateKeyPkcs8(
            Sm2PrivateKey privateKey,
            byte[] output,
            int offset,
            boolean includeParameters) {
        if (privateKey == null) {
            throw new GmSSLException("Null SM2 private key");
        }

        int size = encodedPrivateKeyPkcs8Size(privateKey, includeParameters);
        Bytes.checkRange(output, offset, size);

        int ecPrivateKeyLen = encodedEcPrivateKeySize(privateKey, includeParameters);
        ByteWriter out = new ByteWriter(output, offset, size);
        PrivateKeyInfo.writePrefix(
                PrivateKeyInfo.VERSION_V1,
                Sm2Keys.sm2EcAlgorithmIdentifier(),
                ecPrivateKeyLen,
                out);
        encodeEcPrivateKey(privateKey, output, out.position(), includeParameters);

        return size;
    }

    static byte[] encodePrivateKeyPkcs8(Sm2PrivateKey privateKey) {
        return encodePrivateKeyPkcs8(privateKey, false);
    }

    static byte[] encodePrivateKeyPkcs8(
            Sm2PrivateKey privateKey,
            boolean includeParameters) {
        int size = encodedPrivateKeyPkcs8Size(privateKey, includeParameters);
        byte[] output = new byte[size];

        encodePrivateKeyPkcs8(privateKey, output, 0, includeParameters);

        return output;
    }

    static Sm2PrivateKey decodePrivateKeyPkcs8(byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null SM2 PKCS#8 private key encoding");
        }

        return decodePrivateKeyPkcs8(input, 0, input.length);
    }

    static Sm2PrivateKey decodePrivateKeyPkcs8(byte[] input, int offset, int length) {
        Bytes.checkRange(input, offset, length);

        ByteReader in = new ByteReader(input, offset, length);
        PrivateKeyInfoView pkcs8 = PrivateKeyInfo.readView(in);
        in.requireFullyRead();

        if (pkcs8.version() != PrivateKeyInfo.VERSION_V1) {
            throw new GmSSLException("Invalid PKCS#8 private key version");
        }

        Sm2Keys.requireSm2EcAlgorithmIdentifier(pkcs8.algorithm(), "private key");

        return decodeEcPrivateKey(Sm2Curve.curve(), pkcs8.privateKey());
    }

    static int encodedPrivateKeySec1Size(Sm2PrivateKey privateKey) {
        if (privateKey == null) {
            throw new GmSSLException("Null SM2 private key");
        }

        return encodedEcPrivateKeySize(privateKey, true);
    }

    static byte[] encodePrivateKeySec1(Sm2PrivateKey privateKey) {
        int size = encodedPrivateKeySec1Size(privateKey);
        byte[] output = new byte[size];

        encodePrivateKeySec1(privateKey, output, 0);

        return output;
    }

    static int encodePrivateKeySec1(
            Sm2PrivateKey privateKey,
            byte[] output,
            int offset) {
        if (privateKey == null) {
            throw new GmSSLException("Null SM2 private key");
        }

        int size = encodedPrivateKeySec1Size(privateKey);
        Bytes.checkRange(output, offset, size);

        return encodeEcPrivateKey(privateKey, output, offset, true);
    }

    static Sm2PrivateKey decodePrivateKeySec1(byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null SM2 SEC1 private key encoding");
        }

        return decodePrivateKeySec1(input, 0, input.length);
    }

    static Sm2PrivateKey decodePrivateKeySec1(byte[] input, int offset, int length) {
        Bytes.checkRange(input, offset, length);

        return decodeEcPrivateKey(Sm2Curve.curve(), new ByteSlice(input, offset, length));
    }

    private static int encodedEcPrivateKeySize(
            Sm2PrivateKey privateKey,
            boolean includeParameters) {
        if (privateKey == null) {
            throw new GmSSLException("Null SM2 private key");
        }

        return EcPrivateKeyInfo.encodedSize(
                EcPrivateKeyInfo.VERSION_V1,
                Uint256.BYTE_SIZE,
                includeParameters ? Sm2Keys.sm2EcParameters().length : 0,
                Sm2Keys.UNCOMPRESSED_PUBLIC_KEY_SIZE);
    }

    private static Sm2PrivateKey decodeEcPrivateKey(EcCurve curve, ByteSlice encoded) {
        ByteReader in = new ByteReader(encoded.data(), encoded.offset(), encoded.length());
        EcPrivateKeyInfoView ecPrivateKey = EcPrivateKeyInfo.readView(in);
        in.requireFullyRead();

        if (ecPrivateKey.version() != EcPrivateKeyInfo.VERSION_V1) {
            throw new GmSSLException("Invalid EC private key version");
        }

        ByteSlice dSlice = ecPrivateKey.privateKey();
        if (dSlice.length() != Uint256.BYTE_SIZE) {
            throw new GmSSLException("Invalid SM2 private key length");
        }

        Sm2PrivateKey privateKey = decodePrivateKeyRaw(curve, dSlice);

        ByteSlice parameters = ecPrivateKey.parameters();
        if (parameters != null) {
            ByteReader parametersReader = parameters.reader();
            var parametersOid = Asn1ObjectIdentifier.read(parametersReader);
            parametersReader.requireFullyRead();

            if (!ObjectIdentifierTag.SM2_OID.equals(parametersOid)) {
                throw new GmSSLException("Invalid SM2 SEC1 curve OID");
            }
        }

        ByteSlice publicPoint = ecPrivateKey.publicKey();
        if (publicPoint != null) {
            if (publicPoint.length() != Sm2Keys.UNCOMPRESSED_PUBLIC_KEY_SIZE) {
                throw new GmSSLException("Invalid SM2 public key length");
            }

            EcDraft draft = new EcDraft();
            EcPoint decodedPublicPoint = EcPoint.infinity();
            EcPoint derivedPublicPoint = Sm2PublicKeyUtil.derivePublicPoint(privateKey, draft);
            try {
                EcPointUtil.decode(curve, publicPoint, decodedPublicPoint, draft);
                EcMath.toAffine(curve, derivedPublicPoint, draft);
                if (!Sm2PublicKeyUtil.samePublicKey(decodedPublicPoint, derivedPublicPoint)) {
                    throw new GmSSLException("SM2 private key public point mismatch");
                }
            } finally {
                decodedPublicPoint.clear();
                derivedPublicPoint.clear();
                draft.clear();
            }
        }

        return privateKey;
    }

    private static int encodeEcPrivateKey(
            Sm2PrivateKey privateKey,
            byte[] output,
            int offset,
            boolean includeParameters) {
        int size = encodedEcPrivateKeySize(privateKey, includeParameters);
        Bytes.checkRange(output, offset, size);

        ByteWriter out = new ByteWriter(output, offset, size);
        EcPrivateKeyInfo.writePrefix(
                EcPrivateKeyInfo.VERSION_V1,
                Uint256.BYTE_SIZE,
                includeParameters ? Sm2Keys.sm2EcParameters().length : 0,
                Sm2Keys.UNCOMPRESSED_PUBLIC_KEY_SIZE,
                out);
        privateKey.valueRef().toBytes(output, out.position());

        int afterPrivateKey = out.position() + Uint256.BYTE_SIZE;
        ByteWriter tail = new ByteWriter(
                output,
                afterPrivateKey,
                size - (afterPrivateKey - offset));
        if (includeParameters) {
            EcPrivateKeyInfo.writeParameters(
                    new ByteSlice(Sm2Keys.sm2EcParameters(), 0, Sm2Keys.sm2EcParameters().length),
                    tail);
        }
        EcPrivateKeyInfo.writePublicKeyPrefix(Sm2Keys.UNCOMPRESSED_PUBLIC_KEY_SIZE, tail);

        int publicKeyOffset = tail.position();
        EcDraft draft = new EcDraft();
        EcPoint publicPoint = Sm2PublicKeyUtil.derivePublicPoint(privateKey, draft);
        try {
            EcPointUtil.encodeUncompressed(
                    privateKey.curve(),
                    publicPoint,
                    output,
                    publicKeyOffset,
                    draft);

            return size;
        } finally {
            publicPoint.clear();
            draft.clear();
        }
    }

    private static void checkCurve(EcCurve curve) {
        if (curve == null) {
            throw new GmSSLException("Null EC curve");
        }
    }

    private static void checkRandom(SecureRandom random) {
        if (random == null) {
            throw new GmSSLException("Null secure random");
        }
    }
}
