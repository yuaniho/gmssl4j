package org.yuaniho.pkcs;

import org.yuaniho.asn1.Asn1Integer;
import org.yuaniho.asn1.Asn1Null;
import org.yuaniho.asn1.Asn1OctetString;
import org.yuaniho.asn1.Asn1Sequence;
import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.SecureRandoms;
import org.yuaniho.crypto.cipher.block.BlockCiphers;
import org.yuaniho.sm3.Sm3Pbkdf2;
import org.yuaniho.sm4.Sm4BlockCipherMeta;
import org.yuaniho.tag.ObjectIdentifierTag;
import org.yuaniho.core.ObjectIdentifier;

import java.security.SecureRandom;

import static org.yuaniho.tag.ModeTag.Block.CBC;
import static org.yuaniho.tag.ModeTag.Block.PKCS7_PADDING;

public final class PrivateKeyEncryptedUtil {
    public static final int DEFAULT_SALT_SIZE = 16;
    public static final int DEFAULT_IV_SIZE = 16;
    public static final int DEFAULT_ITERATIONS = 65536;
    public static final int DEFAULT_KEY_SIZE = 16;

    private PrivateKeyEncryptedUtil() {}

    public static byte[] encrypt(byte[] privateKeyInfo, byte[] password) {
        return encrypt(privateKeyInfo, password, SecureRandoms.getDefault());
    }

    public static byte[] encrypt(byte[] privateKeyInfo, byte[] password, SecureRandom random) {
        return encrypt(privateKeyInfo, password, DEFAULT_ITERATIONS, random);
    }

    public static byte[] encrypt(
            byte[] privateKeyInfo,
            byte[] password,
            int iterations,
            SecureRandom random) {
        checkPrivateKeyInfo(privateKeyInfo);
        checkPassword(password);
        checkIterations(iterations);
        checkRandom(random);

        byte[] salt = new byte[DEFAULT_SALT_SIZE];
        byte[] iv = new byte[DEFAULT_IV_SIZE];
        byte[] key = null;
        byte[] encryptedData = null;

        try {
            random.nextBytes(salt);
            random.nextBytes(iv);

            key = Sm3Pbkdf2.derive(password, salt, iterations, DEFAULT_KEY_SIZE);
            encryptedData = BlockCiphers.encrypt(
                    Sm4BlockCipherMeta.SM4_META,
                    CBC,
                    PKCS7_PADDING,
                    key,
                    iv,
                    privateKeyInfo);

            return encodeEncryptedPrivateKeyInfo(
                    salt,
                    iterations,
                    DEFAULT_KEY_SIZE,
                    iv,
                    encryptedData);
        } finally {
            Bytes.clear(salt);
            Bytes.clear(iv);
            Bytes.clear(key);
            Bytes.clear(encryptedData);
        }
    }

    public static byte[] decrypt(byte[] encryptedPrivateKeyInfo, byte[] password) {
        if (encryptedPrivateKeyInfo == null || encryptedPrivateKeyInfo.length == 0) {
            throw new GmSSLException("Invalid encrypted private key info");
        }
        checkPassword(password);

        Pbes2Params params = decodeEncryptedPrivateKeyInfo(encryptedPrivateKeyInfo);
        byte[] key = null;

        try {
            key = Sm3Pbkdf2.derive(
                    password,
                    params.salt(),
                    params.iterations(),
                    params.keySize());

            return BlockCiphers.decrypt(
                    Sm4BlockCipherMeta.SM4_META,
                    CBC,
                    PKCS7_PADDING,
                    key,
                    params.iv(),
                    params.encryptedData());
        } finally {
            Bytes.clear(key);
            params.clear();
        }
    }

    private static byte[] encodeEncryptedPrivateKeyInfo(
            byte[] salt,
            int iterations,
            int keySize,
            byte[] iv,
            byte[] encryptedData) {
        byte[] pbkdf2Params = encodePbkdf2Params(salt, iterations, keySize);
        byte[] kdf = AlgorithmIdentifier.encode(ObjectIdentifierTag.PBKDF2_OID, pbkdf2Params);

        byte[] sm4CbcParams = encodeOctetString(iv);
        byte[] encryptionScheme = AlgorithmIdentifier.encode(
                ObjectIdentifierTag.SM4_CBC_OID,
                sm4CbcParams);

        byte[] pbes2Params = encodePbes2Params(kdf, encryptionScheme);
        byte[] algorithm = AlgorithmIdentifier.encode(ObjectIdentifierTag.PBES2_OID, pbes2Params);

        int contentLen = algorithm.length + Asn1OctetString.encodedSize(encryptedData.length);
        byte[] output = new byte[Asn1Sequence.encodedSize(contentLen)];
        ByteWriter out = new ByteWriter(output);

        Asn1Sequence.writeHeader(contentLen, out);
        out.writeBytes(algorithm);
        Asn1OctetString.write(encryptedData, out);

        out.requireFullyWritten();
        return output;
    }

    private static byte[] encodePbkdf2Params(byte[] salt, int iterations, int keySize) {
        byte[] prf = AlgorithmIdentifier.encode(ObjectIdentifierTag.HMAC_SM3_OID, null);

        int contentLen =
                Asn1OctetString.encodedSize(salt.length)
                        + Asn1Integer.encodedSizeOfInt(iterations)
                        + Asn1Integer.encodedSizeOfInt(keySize)
                        + prf.length;

        byte[] output = new byte[Asn1Sequence.encodedSize(contentLen)];
        ByteWriter out = new ByteWriter(output);

        Asn1Sequence.writeHeader(contentLen, out);
        Asn1OctetString.write(salt, out);
        Asn1Integer.writeInt(iterations, out);
        Asn1Integer.writeInt(keySize, out);
        out.writeBytes(prf);

        out.requireFullyWritten();
        return output;
    }

    private static byte[] encodePbes2Params(byte[] kdf, byte[] encryptionScheme) {
        int contentLen = kdf.length + encryptionScheme.length;
        byte[] output = new byte[Asn1Sequence.encodedSize(contentLen)];
        ByteWriter out = new ByteWriter(output);

        Asn1Sequence.writeHeader(contentLen, out);
        out.writeBytes(kdf);
        out.writeBytes(encryptionScheme);

        out.requireFullyWritten();
        return output;
    }

    private static byte[] encodeOctetString(byte[] value) {
        byte[] output = new byte[Asn1OctetString.encodedSize(value.length)];
        ByteWriter out = new ByteWriter(output);

        Asn1OctetString.write(value, out);

        out.requireFullyWritten();
        return output;
    }

    private static Pbes2Params decodeEncryptedPrivateKeyInfo(byte[] input) {
        ByteReader in = new ByteReader(input);
        ByteReader encryptedPrivateKeyInfo = Asn1Sequence.read(in);

        AlgorithmIdentifier algorithm = AlgorithmIdentifier.read(encryptedPrivateKeyInfo);
        requireAlgorithm(
                algorithm,
                ObjectIdentifierTag.PBES2_OID,
                "encrypted private key algorithm");

        ByteReader pbes2Params = parametersSequenceReader(algorithm, "PBES2 parameters");

        Pbkdf2Params kdf = readPbkdf2Params(pbes2Params);
        byte[] iv = readSm4CbcParams(pbes2Params);

        Asn1Sequence.requireFullyRead(pbes2Params);

        ByteSlice encryptedDataSlice = Asn1OctetString.read(encryptedPrivateKeyInfo);
        if (encryptedDataSlice.length() == 0) {
            throw new GmSSLException("Invalid encrypted private key data");
        }

        Asn1Sequence.requireFullyRead(encryptedPrivateKeyInfo);
        in.requireFullyRead();

        return new Pbes2Params(
                kdf.salt(),
                kdf.iterations(),
                kdf.keySize(),
                iv,
                encryptedDataSlice.copy());
    }

    private static Pbkdf2Params readPbkdf2Params(ByteReader pbes2Params) {
        AlgorithmIdentifier kdf = AlgorithmIdentifier.read(pbes2Params);
        requireAlgorithm(kdf, ObjectIdentifierTag.PBKDF2_OID, "encrypted private key KDF");

        ByteReader pbkdf2Params = parametersSequenceReader(kdf, "PBKDF2 parameters");

        ByteSlice saltSlice = Asn1OctetString.read(pbkdf2Params);
        int iterations = Asn1Integer.readInt(pbkdf2Params);

        Integer keySize = Asn1Integer.readIntIfPresent(pbkdf2Params);
        if (keySize == null) {
            keySize = DEFAULT_KEY_SIZE;
        }
        AlgorithmIdentifier prf = AlgorithmIdentifier.read(pbkdf2Params);
        requireAlgorithm(prf, ObjectIdentifierTag.HMAC_SM3_OID, "encrypted private key PRF");
        requireAbsentOrNullParameters(prf, "encrypted private key PRF");

        Asn1Sequence.requireFullyRead(pbkdf2Params);

        byte[] salt = saltSlice.copy();

        try {
            checkSalt(salt);
            checkIterations(iterations);
            checkKeySize(keySize);
            return new Pbkdf2Params(salt, iterations, keySize);
        } catch (RuntimeException e) {
            Bytes.clear(salt);
            throw e;
        }
    }

    private static byte[] readSm4CbcParams(ByteReader pbes2Params) {
        AlgorithmIdentifier encryptionScheme = AlgorithmIdentifier.read(pbes2Params);
        requireAlgorithm(
                encryptionScheme,
                ObjectIdentifierTag.SM4_CBC_OID,
                "encrypted private key cipher");

        ByteReader params = parametersReader(encryptionScheme, "SM4-CBC parameters");

        ByteSlice ivSlice = Asn1OctetString.read(params);
        if (ivSlice.length() != DEFAULT_IV_SIZE) {
            throw new GmSSLException("Invalid encrypted private key IV");
        }

        params.requireFullyRead();
        return ivSlice.copy();
    }

    private static ByteReader parametersReader(AlgorithmIdentifier algorithm, String name) {
        if (!algorithm.hasParameters()) {
            throw new GmSSLException("Missing " + name);
        }
        return algorithm.parametersReader();
    }

    private static ByteReader parametersSequenceReader(AlgorithmIdentifier algorithm, String name) {
        ByteReader parameters = parametersReader(algorithm, name);
        ByteReader sequence = Asn1Sequence.read(parameters);
        parameters.requireFullyRead();
        return sequence;
    }

    private static void requireAlgorithm(
            AlgorithmIdentifier algorithm,
            ObjectIdentifier expected,
            String name) {
        if (algorithm == null) {
            throw new GmSSLException("Missing " + name);
        }

        if (!expected.equals(algorithm.getAlgorithm())) {
            throw new GmSSLException("Unsupported " + name);
        }
    }

    private static void requireAbsentOrNullParameters(AlgorithmIdentifier algorithm, String name) {
        byte[] parameters = algorithm.getParameters();
        if (parameters == null) {
            return;
        }

        ByteReader in = new ByteReader(parameters);
        Asn1Null.read(in);
        in.requireFullyRead();
    }

    private static void checkPrivateKeyInfo(byte[] privateKeyInfo) {
        if (privateKeyInfo == null || privateKeyInfo.length == 0) {
            throw new GmSSLException("Invalid private key info");
        }
    }

    private static void checkPassword(byte[] password) {
        if (password == null) {
            throw new GmSSLException("Null encrypted private key password");
        }
    }

    private static void checkSalt(byte[] salt) {
        if (salt == null || salt.length == 0 || salt.length > Sm3Pbkdf2.MAX_SALT_SIZE) {
            throw new GmSSLException("Invalid encrypted private key salt");
        }
    }

    private static void checkIterations(int iterations) {
        if (iterations < Sm3Pbkdf2.MIN_ITERATIONS || iterations > Sm3Pbkdf2.MAX_ITERATIONS) {
            throw new GmSSLException("Invalid encrypted private key iteration count");
        }
    }

    private static void checkKeySize(int keySize) {
        if (keySize != DEFAULT_KEY_SIZE) {
            throw new GmSSLException("Invalid encrypted private key key size");
        }
    }

    private static void checkRandom(SecureRandom random) {
        if (random == null) {
            throw new GmSSLException("Null secure random");
        }
    }
}
