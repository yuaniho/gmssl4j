package org.yuaniho.sm2.key;

import org.yuaniho.sm2.curve.Sm2Curve;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.SecureRandoms;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.ec.EcPointUtil;
import org.yuaniho.pkcs.AlgorithmIdentifier;
import org.yuaniho.tag.ObjectIdentifierTag;

import java.security.KeyPair;
import java.security.SecureRandom;

public final class Sm2Keys {
    public static final int UNCOMPRESSED_PUBLIC_KEY_SIZE = EcPointUtil.UNCOMPRESSED_SIZE;
    private static final byte[] SM2_EC_PARAMETERS =
            AlgorithmIdentifier.encodeOidToParameter(ObjectIdentifierTag.SM2_OID);
    private static final AlgorithmIdentifier SM2_EC_ALGORITHM_IDENTIFIER =
            new AlgorithmIdentifier(
                    ObjectIdentifierTag.EC_PUBLIC_KEY_OID,
                    SM2_EC_PARAMETERS);

    private Sm2Keys() {}

    public static Sm2PrivateKey generatePrivateKey() {
        return generatePrivateKey(SecureRandoms.getDefault());
    }

    public static Sm2PrivateKey generatePrivateKey(SecureRandom random) {
        return generatePrivateKey(Sm2Curve.curve(), random);
    }

    public static Sm2PrivateKey generatePrivateKey(EcCurve curve) {
        return generatePrivateKey(curve, SecureRandoms.getDefault());
    }

    public static Sm2PrivateKey generatePrivateKey(EcCurve curve, SecureRandom random) {
        return Sm2PrivateKeyUtil.generatePrivateKey(curve, random);
    }

    public static Sm2PublicKey publicKeyFromPrivate(Sm2PrivateKey privateKey) {
        return Sm2PublicKeyUtil.publicKeyFromPrivate(privateKey);
    }

    static Sm2PublicKey derivePublicKey(Sm2PrivateKey privateKey) {
        return Sm2PublicKeyUtil.derivePublicKey(privateKey);
    }

    public static KeyPair generateKeyPair() {
        return generateKeyPair(SecureRandoms.getDefault());
    }

    public static KeyPair generateKeyPair(SecureRandom random) {
        return generateKeyPair(Sm2Curve.curve(), random);
    }

    public static KeyPair generateKeyPair(EcCurve curve) {
        return generateKeyPair(curve, SecureRandoms.getDefault());
    }

    public static KeyPair generateKeyPair(EcCurve curve, SecureRandom random) {
        return Sm2PrivateKeyUtil.generateKeyPair(curve, random);
    }

    public static byte[] encodePrivateKeyRaw(Sm2PrivateKey privateKey) {
        return Sm2PrivateKeyUtil.encodePrivateKeyRaw(privateKey);
    }

    public static Sm2PrivateKey decodePrivateKeyRaw(byte[] encoded) {
        return Sm2PrivateKeyUtil.decodePrivateKeyRaw(encoded);
    }

    public static Sm2PrivateKey decodePrivateKeyRaw(EcCurve curve, byte[] encoded) {
        return Sm2PrivateKeyUtil.decodePrivateKeyRaw(curve, encoded);
    }

    public static byte[] encodePublicKeyUncompressed(Sm2PublicKey publicKey) {
        return Sm2PublicKeyUtil.encodePublicKeyUncompressed(publicKey);
    }

    public static Sm2PublicKey decodePublicKeyUncompressed(byte[] encoded) {
        return Sm2PublicKeyUtil.decodePublicKeyUncompressed(encoded);
    }

    public static Sm2PublicKey decodePublicKeyUncompressed(EcCurve curve, byte[] encoded) {
        return Sm2PublicKeyUtil.decodePublicKeyUncompressed(curve, encoded);
    }

    public static byte[] encodePublicKeyCompressed(Sm2PublicKey publicKey) {
        return Sm2PublicKeyUtil.encodePublicKeyCompressed(publicKey);
    }

    public static Sm2PublicKey decodePublicKeyCompressed(byte[] encoded) {
        return Sm2PublicKeyUtil.decodePublicKeyCompressed(encoded);
    }

    public static Sm2PublicKey decodePublicKeyCompressed(EcCurve curve, byte[] encoded) {
        return Sm2PublicKeyUtil.decodePublicKeyCompressed(curve, encoded);
    }

    public static int encodedPublicKeyX509Size(Sm2PublicKey publicKey) {
        return Sm2PublicKeyUtil.encodedPublicKeyX509Size(publicKey);
    }

    public static byte[] encodePublicKeyX509(Sm2PublicKey publicKey) {
        return Sm2PublicKeyUtil.encodePublicKeyX509(publicKey);
    }

    public static int encodePublicKeyX509(
            Sm2PublicKey publicKey,
            byte[] output,
            int offset) {
        return Sm2PublicKeyUtil.encodePublicKeyX509(publicKey, output, offset);
    }

    public static Sm2PublicKey decodePublicKeyX509(byte[] input) {
        return Sm2PublicKeyUtil.decodePublicKeyX509(input);
    }

    public static Sm2PublicKey decodePublicKeyX509(byte[] input, int offset, int length) {
        return Sm2PublicKeyUtil.decodePublicKeyX509(input, offset, length);
    }

    public static String encodePublicKeyPem(Sm2PublicKey publicKey) {
        return Sm2PemUtil.encodePublicKeyPem(publicKey);
    }

    public static Sm2PublicKey decodePublicKeyPem(String pem) {
        return Sm2PemUtil.decodePublicKeyPem(pem);
    }

    public static int encodedPrivateKeyPkcs8Size(Sm2PrivateKey privateKey) {
        return Sm2PrivateKeyUtil.encodedPrivateKeyPkcs8Size(privateKey);
    }

    public static int encodePrivateKeyPkcs8(
            Sm2PrivateKey privateKey,
            byte[] output,
            int offset) {
        return Sm2PrivateKeyUtil.encodePrivateKeyPkcs8(privateKey, output, offset);
    }

    public static byte[] encodePrivateKeyPkcs8(Sm2PrivateKey privateKey) {
        return Sm2PrivateKeyUtil.encodePrivateKeyPkcs8(privateKey);
    }

    public static Sm2PrivateKey decodePrivateKeyPkcs8(byte[] input) {
        return Sm2PrivateKeyUtil.decodePrivateKeyPkcs8(input);
    }

    public static Sm2PrivateKey decodePrivateKeyPkcs8(byte[] input, int offset, int length) {
        return Sm2PrivateKeyUtil.decodePrivateKeyPkcs8(input, offset, length);
    }

    public static String encodePrivateKeyPem(Sm2PrivateKey privateKey) {
        return Sm2PemUtil.encodePrivateKeyPem(privateKey);
    }

    public static Sm2PrivateKey decodePrivateKeyPem(String pem) {
        return Sm2PemUtil.decodePrivateKeyPem(pem);
    }

    public static String encodeEncryptedPrivateKeyPem(Sm2PrivateKey privateKey, byte[] password) {
        return Sm2PemUtil.encodeEncryptedPrivateKeyPem(privateKey, password);
    }

    public static String encodeEncryptedPrivateKeyPem(
            Sm2PrivateKey privateKey,
            byte[] password,
            SecureRandom random) {
        return Sm2PemUtil.encodeEncryptedPrivateKeyPem(privateKey, password, random);
    }

    public static Sm2PrivateKey decodeEncryptedPrivateKeyPem(String pem, byte[] password) {
        return Sm2PemUtil.decodeEncryptedPrivateKeyPem(pem, password);
    }

    public static int encodedPrivateKeySec1Size(Sm2PrivateKey privateKey) {
        return Sm2PrivateKeyUtil.encodedPrivateKeySec1Size(privateKey);
    }

    public static byte[] encodePrivateKeySec1(Sm2PrivateKey privateKey) {
        return Sm2PrivateKeyUtil.encodePrivateKeySec1(privateKey);
    }

    public static int encodePrivateKeySec1(
            Sm2PrivateKey privateKey,
            byte[] output,
            int offset) {
        return Sm2PrivateKeyUtil.encodePrivateKeySec1(privateKey, output, offset);
    }

    public static Sm2PrivateKey decodePrivateKeySec1(byte[] input) {
        return Sm2PrivateKeyUtil.decodePrivateKeySec1(input);
    }

    public static Sm2PrivateKey decodePrivateKeySec1(byte[] input, int offset, int length) {
        return Sm2PrivateKeyUtil.decodePrivateKeySec1(input, offset, length);
    }

    public static String encodePrivateKeySec1Pem(Sm2PrivateKey privateKey) {
        return Sm2PemUtil.encodePrivateKeySec1Pem(privateKey);
    }

    public static Sm2PrivateKey decodePrivateKeySec1Pem(String pem) {
        return Sm2PemUtil.decodePrivateKeySec1Pem(pem);
    }

    static byte[] sm2EcParameters() {
        return SM2_EC_PARAMETERS;
    }

    static AlgorithmIdentifier sm2EcAlgorithmIdentifier() {
        return SM2_EC_ALGORITHM_IDENTIFIER;
    }

    static void requireSm2EcAlgorithmIdentifier(
            AlgorithmIdentifier algorithm,
            String name) {
        if (algorithm == null) {
            throw new GmSSLException("Missing " + name);
        }

        if (!ObjectIdentifierTag.EC_PUBLIC_KEY_OID.equals(algorithm.getAlgorithm())) {
            throw new GmSSLException("Invalid " + name + " algorithm OID");
        }

        var curveOid = algorithm.readOidFromParameter(name + " parameters");

        if (!ObjectIdentifierTag.SM2_OID.equals(curveOid)) {
            throw new GmSSLException("Invalid SM2 curve OID");
        }
    }
}
