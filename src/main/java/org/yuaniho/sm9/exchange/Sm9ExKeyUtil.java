package org.yuaniho.sm9.exchange;

import org.yuaniho.asn1.Asn1BitString;
import org.yuaniho.asn1.Asn1Integer;
import org.yuaniho.asn1.Asn1Sequence;
import org.yuaniho.core.Base64Util;
import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.Hex;
import org.yuaniho.crypto.math.Uint256;
import org.yuaniho.pem.PemUtil;
import org.yuaniho.pkcs.AlgorithmIdentifier;
import org.yuaniho.pkcs.PrivateKeyEncryptedUtil;
import org.yuaniho.pkcs.PrivateKeyInfo;
import org.yuaniho.sm9.math.G1Point;
import org.yuaniho.sm9.math.G2Point;
import org.yuaniho.sm9.base.Sm9Encoding;
import org.yuaniho.tag.ObjectIdentifierTag;

import java.security.SecureRandom;

public final class Sm9ExKeyUtil {
    public static final String PEM_EXCH_MASTER_KEY = "SM9 EXCHANGE MASTER KEY";
    public static final String PEM_EXCH_PUBLIC_KEY = "SM9 EXCHANGE PUBLIC KEY";
    public static final String PEM_EXCH_PRIVATE_KEY = "SM9 EXCHANGE PRIVATE KEY";
    public static final String PEM_GMSSL_EXCH_MASTER_KEY = "ENCRYPTED SM9 EXCHANGE MASTER KEY";
    public static final String PEM_GMSSL_EXCH_PRIVATE_KEY = "ENCRYPTED SM9 EXCHANGE PRIVATE KEY";
    private static final AlgorithmIdentifier GMSSL_EXCH_MASTER_KEY_ALGORITHM =
            new AlgorithmIdentifier(
                    ObjectIdentifierTag.SM9_OID,
                    AlgorithmIdentifier.encodeOidToParameter(ObjectIdentifierTag.SM9_KEY_EXCHANGE_OID));
    private static final AlgorithmIdentifier GMSSL_EXCH_PRIVATE_KEY_ALGORITHM =
            new AlgorithmIdentifier(ObjectIdentifierTag.SM9_KEY_EXCHANGE_OID, null);

    private Sm9ExKeyUtil() {}

    public static int encodedMasterKeyDerSize(Sm9ExMasterKey key) {
        if (key == null) {
            throw new GmSSLException("Null SM9 key exchange master key");
        }
        byte[] scalar = Sm9Encoding.scalarToBytes(key.scalarRef());
        try {
            int contentLen = Asn1Integer.encodedSize(scalar)
                    + Asn1BitString.encodedSizeOfOctets(Sm9Encoding.G1_UNCOMPRESSED_SIZE);
            return Asn1Sequence.encodedSize(contentLen);
        } finally {
            Bytes.clear(scalar);
        }
    }

    public static byte[] encodeMasterKeyDer(Sm9ExMasterKey key) {
        int size = encodedMasterKeyDerSize(key);
        byte[] output = new byte[size];
        encodeMasterKeyDer(key, output, 0);
        return output;
    }

    public static int encodeMasterKeyDer(Sm9ExMasterKey key, byte[] output, int offset) {
        int size = encodedMasterKeyDerSize(key);
        Bytes.checkRange(output, offset, size);
        byte[] scalar = Sm9Encoding.scalarToBytes(key.scalarRef());
        byte[] publicPoint = Sm9Encoding.g1ToBytes(key.publicPoint());
        try {
            int contentLen = Asn1Integer.encodedSize(scalar)
                    + Asn1BitString.encodedSizeOfOctets(publicPoint.length);
            ByteWriter out = new ByteWriter(output, offset, size);
            Asn1Sequence.writeHeader(contentLen, out);
            Asn1Integer.write(scalar, out);
            Asn1BitString.writeOctets(publicPoint, out);
            out.requireFullyWritten();
            return size;
        } finally {
            Bytes.clear(scalar);
            Bytes.clear(publicPoint);
        }
    }

    public static Sm9ExMasterKey decodeMasterKeyDer(byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null SM9 key exchange master key DER encoding");
        }
        return decodeMasterKeyDer(input, 0, input.length);
    }

    public static Sm9ExMasterKey decodeMasterKeyDer(byte[] input, int offset, int length) {
        ByteReader seq = sequenceReader(input, offset, length);
        Uint256 scalar = uint256FromUnsignedBytes(Asn1Integer.read(seq), "master secret");
        G1Point publicPoint = readG1(seq, "master public key");
        requireFullyRead(seq);
        return new Sm9ExMasterKey(scalar, publicPoint);
    }

    public static int encodedPublicKeyDerSize(Sm9ExPublicKey key) {
        if (key == null) {
            throw new GmSSLException("Null SM9 key exchange public key");
        }
        return Asn1Sequence.encodedSize(Asn1BitString.encodedSizeOfOctets(Sm9Encoding.G1_UNCOMPRESSED_SIZE));
    }

    public static byte[] encodePublicKeyDer(Sm9ExPublicKey key) {
        int size = encodedPublicKeyDerSize(key);
        byte[] output = new byte[size];
        encodePublicKeyDer(key, output, 0);
        return output;
    }

    public static int encodePublicKeyDer(Sm9ExPublicKey key, byte[] output, int offset) {
        if (key == null) {
            throw new GmSSLException("Null SM9 key exchange public key");
        }
        int size = encodedPublicKeyDerSize(key);
        Bytes.checkRange(output, offset, size);
        byte[] publicPoint = key.toUncompressed();
        try {
            ByteWriter out = new ByteWriter(output, offset, size);
            Asn1Sequence.writeHeader(Asn1BitString.encodedSizeOfOctets(publicPoint.length), out);
            Asn1BitString.writeOctets(publicPoint, out);
            out.requireFullyWritten();
            return size;
        } finally {
            Bytes.clear(publicPoint);
        }
    }

    public static Sm9ExPublicKey decodePublicKeyDer(byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null SM9 key exchange public key DER encoding");
        }
        return decodePublicKeyDer(input, 0, input.length);
    }

    public static Sm9ExPublicKey decodePublicKeyDer(byte[] input, int offset, int length) {
        ByteReader seq = sequenceReader(input, offset, length);
        G1Point publicPoint = readG1(seq, "public key");
        requireFullyRead(seq);
        return new Sm9ExPublicKey(publicPoint);
    }

    public static int encodedPrivateKeyDerSize(Sm9ExPrivateKey key) {
        if (key == null) {
            throw new GmSSLException("Null SM9 key exchange private key");
        }
        int contentLen = Asn1BitString.encodedSizeOfOctets(Sm9Encoding.G2_UNCOMPRESSED_SIZE)
                + Asn1BitString.encodedSizeOfOctets(Sm9Encoding.G1_UNCOMPRESSED_SIZE);
        return Asn1Sequence.encodedSize(contentLen);
    }

    public static byte[] encodePrivateKeyDer(Sm9ExPrivateKey key) {
        int size = encodedPrivateKeyDerSize(key);
        byte[] output = new byte[size];
        encodePrivateKeyDer(key, output, 0);
        return output;
    }

    public static int encodePrivateKeyDer(Sm9ExPrivateKey key, byte[] output, int offset) {
        if (key == null) {
            throw new GmSSLException("Null SM9 key exchange private key");
        }
        int size = encodedPrivateKeyDerSize(key);
        Bytes.checkRange(output, offset, size);
        byte[] privatePoint = key.toUncompressed();
        byte[] publicPoint = Sm9Encoding.g1ToBytes(key.publicPoint());
        try {
            int contentLen = Asn1BitString.encodedSizeOfOctets(privatePoint.length)
                    + Asn1BitString.encodedSizeOfOctets(publicPoint.length);
            ByteWriter out = new ByteWriter(output, offset, size);
            Asn1Sequence.writeHeader(contentLen, out);
            Asn1BitString.writeOctets(privatePoint, out);
            Asn1BitString.writeOctets(publicPoint, out);
            out.requireFullyWritten();
            return size;
        } finally {
            Bytes.clear(privatePoint);
            Bytes.clear(publicPoint);
        }
    }

    public static Sm9ExPrivateKey decodePrivateKeyDer(byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null SM9 key exchange private key DER encoding");
        }
        return decodePrivateKeyDer(input, 0, input.length);
    }

    public static Sm9ExPrivateKey decodePrivateKeyDer(byte[] input, int offset, int length) {
        ByteReader seq = sequenceReader(input, offset, length);
        G2Point privatePoint = readG2(seq, "private key");
        G1Point publicPoint = readG1(seq, "private key public point");
        requireFullyRead(seq);
        return new Sm9ExPrivateKey(privatePoint, publicPoint);
    }

    public static byte[] encodeMasterKeyInfo(Sm9ExMasterKey key) {
        byte[] der = null;
        try {
            der = encodeMasterKeyDer(key);
            return PrivateKeyInfo.encode(
                    PrivateKeyInfo.VERSION_V1,
                    GMSSL_EXCH_MASTER_KEY_ALGORITHM,
                    der);
        } finally {
            Bytes.clear(der);
        }
    }

    public static Sm9ExMasterKey decodeMasterKeyInfo(byte[] input) {
        PrivateKeyInfo info = PrivateKeyInfo.decode(input);
        requireKeyInfoVersion(info);
        requireMasterKeyInfoAlgorithm(info.getAlgorithm(), "SM9 key exchange master key");
        byte[] der = info.getPrivateKey();
        try {
            return decodeMasterKeyDer(der);
        } finally {
            Bytes.clear(der);
        }
    }

    public static byte[] encodePrivateKeyInfo(Sm9ExPrivateKey key) {
        byte[] der = null;
        try {
            der = encodePrivateKeyDer(key);
            return PrivateKeyInfo.encode(
                    PrivateKeyInfo.VERSION_V1,
                    GMSSL_EXCH_PRIVATE_KEY_ALGORITHM,
                    der);
        } finally {
            Bytes.clear(der);
        }
    }

    public static Sm9ExPrivateKey decodePrivateKeyInfo(byte[] input) {
        PrivateKeyInfo info = PrivateKeyInfo.decode(input);
        requireKeyInfoVersion(info);
        requirePrivateKeyInfoAlgorithm(info.getAlgorithm(), "SM9 key exchange private key");
        byte[] der = info.getPrivateKey();
        try {
            return decodePrivateKeyDer(der);
        } finally {
            Bytes.clear(der);
        }
    }

    public static byte[] encodeEncryptedMasterKeyDer(Sm9ExMasterKey key, byte[] password) {
        return encodeEncryptedMasterKeyDer(key, password, new SecureRandom());
    }

    public static byte[] encodeEncryptedMasterKeyDer(
            Sm9ExMasterKey key,
            byte[] password,
            SecureRandom random) {
        byte[] keyInfo = null;
        try {
            keyInfo = encodeMasterKeyInfo(key);
            return PrivateKeyEncryptedUtil.encrypt(keyInfo, password, random);
        } finally {
            Bytes.clear(keyInfo);
        }
    }

    public static Sm9ExMasterKey decodeEncryptedMasterKeyDer(byte[] der, byte[] password) {
        byte[] keyInfo = null;
        try {
            keyInfo = PrivateKeyEncryptedUtil.decrypt(der, password);
            return decodeMasterKeyInfo(keyInfo);
        } finally {
            Bytes.clear(keyInfo);
        }
    }

    public static byte[] encodeEncryptedPrivateKeyDer(Sm9ExPrivateKey key, byte[] password) {
        return encodeEncryptedPrivateKeyDer(key, password, new SecureRandom());
    }

    public static byte[] encodeEncryptedPrivateKeyDer(
            Sm9ExPrivateKey key,
            byte[] password,
            SecureRandom random) {
        byte[] keyInfo = null;
        try {
            keyInfo = encodePrivateKeyInfo(key);
            return PrivateKeyEncryptedUtil.encrypt(keyInfo, password, random);
        } finally {
            Bytes.clear(keyInfo);
        }
    }

    public static Sm9ExPrivateKey decodeEncryptedPrivateKeyDer(byte[] der, byte[] password) {
        byte[] keyInfo = null;
        try {
            keyInfo = PrivateKeyEncryptedUtil.decrypt(der, password);
            return decodePrivateKeyInfo(keyInfo);
        } finally {
            Bytes.clear(keyInfo);
        }
    }

    public static String encodeMasterKeyPem(Sm9ExMasterKey key) {
        return PemUtil.encode(PEM_EXCH_MASTER_KEY, encodeMasterKeyDer(key));
    }

    public static Sm9ExMasterKey decodeMasterKeyPem(String pem) {
        return decodeMasterKeyDer(PemUtil.decode(PEM_EXCH_MASTER_KEY, pem));
    }

    public static String encodePublicKeyPem(Sm9ExPublicKey key) {
        return PemUtil.encode(PEM_EXCH_PUBLIC_KEY, encodePublicKeyDer(key));
    }

    public static Sm9ExPublicKey decodePublicKeyPem(String pem) {
        return decodePublicKeyDer(PemUtil.decode(PEM_EXCH_PUBLIC_KEY, pem));
    }

    public static String encodePrivateKeyPem(Sm9ExPrivateKey key) {
        return PemUtil.encode(PEM_EXCH_PRIVATE_KEY, encodePrivateKeyDer(key));
    }

    public static Sm9ExPrivateKey decodePrivateKeyPem(String pem) {
        return decodePrivateKeyDer(PemUtil.decode(PEM_EXCH_PRIVATE_KEY, pem));
    }

    public static String encodeEncryptedMasterKeyPem(Sm9ExMasterKey key, byte[] password) {
        return encodeEncryptedMasterKeyPem(key, password, new SecureRandom());
    }

    public static String encodeEncryptedMasterKeyPem(
            Sm9ExMasterKey key,
            byte[] password,
            SecureRandom random) {
        byte[] encrypted = null;
        try {
            encrypted = encodeEncryptedMasterKeyDer(key, password, random);
            return PemUtil.encode(PEM_GMSSL_EXCH_MASTER_KEY, encrypted);
        } finally {
            Bytes.clear(encrypted);
        }
    }

    public static Sm9ExMasterKey decodeEncryptedMasterKeyPem(String pem, byte[] password) {
        byte[] encrypted = null;
        try {
            encrypted = PemUtil.decode(PEM_GMSSL_EXCH_MASTER_KEY, pem);
            return decodeEncryptedMasterKeyDer(encrypted, password);
        } finally {
            Bytes.clear(encrypted);
        }
    }

    public static String encodeEncryptedPrivateKeyPem(Sm9ExPrivateKey key, byte[] password) {
        return encodeEncryptedPrivateKeyPem(key, password, new SecureRandom());
    }

    public static String encodeEncryptedPrivateKeyPem(
            Sm9ExPrivateKey key,
            byte[] password,
            SecureRandom random) {
        byte[] encrypted = null;
        try {
            encrypted = encodeEncryptedPrivateKeyDer(key, password, random);
            return PemUtil.encode(PEM_GMSSL_EXCH_PRIVATE_KEY, encrypted);
        } finally {
            Bytes.clear(encrypted);
        }
    }

    public static Sm9ExPrivateKey decodeEncryptedPrivateKeyPem(String pem, byte[] password) {
        byte[] encrypted = null;
        try {
            encrypted = PemUtil.decode(PEM_GMSSL_EXCH_PRIVATE_KEY, pem);
            return decodeEncryptedPrivateKeyDer(encrypted, password);
        } finally {
            Bytes.clear(encrypted);
        }
    }

    public static String encodeMasterKeyDerHex(Sm9ExMasterKey key) {
        return Hex.encode(encodeMasterKeyDer(key));
    }

    public static Sm9ExMasterKey decodeMasterKeyDerHex(String hex) {
        return decodeMasterKeyDer(Hex.decode(hex));
    }

    public static String encodePublicKeyDerHex(Sm9ExPublicKey key) {
        return Hex.encode(encodePublicKeyDer(key));
    }

    public static Sm9ExPublicKey decodePublicKeyDerHex(String hex) {
        return decodePublicKeyDer(Hex.decode(hex));
    }

    public static String encodePrivateKeyDerHex(Sm9ExPrivateKey key) {
        return Hex.encode(encodePrivateKeyDer(key));
    }

    public static Sm9ExPrivateKey decodePrivateKeyDerHex(String hex) {
        return decodePrivateKeyDer(Hex.decode(hex));
    }

    public static String encodeMasterKeyDerBase64(Sm9ExMasterKey key) {
        return Base64Util.encode(encodeMasterKeyDer(key));
    }

    public static Sm9ExMasterKey decodeMasterKeyDerBase64(String base64) {
        return decodeMasterKeyDer(Base64Util.decode(base64));
    }

    public static String encodePublicKeyDerBase64(Sm9ExPublicKey key) {
        return Base64Util.encode(encodePublicKeyDer(key));
    }

    public static Sm9ExPublicKey decodePublicKeyDerBase64(String base64) {
        return decodePublicKeyDer(Base64Util.decode(base64));
    }

    public static String encodePrivateKeyDerBase64(Sm9ExPrivateKey key) {
        return Base64Util.encode(encodePrivateKeyDer(key));
    }

    public static Sm9ExPrivateKey decodePrivateKeyDerBase64(String base64) {
        return decodePrivateKeyDer(Base64Util.decode(base64));
    }

    private static ByteReader sequenceReader(byte[] input, int offset, int length) {
        Bytes.checkRange(input, offset, length);
        ByteReader in = new ByteReader(input, offset, length);
        ByteReader seq = Asn1Sequence.read(in);
        in.requireFullyRead();
        return seq;
    }

    private static void requireFullyRead(ByteReader seq) {
        Asn1Sequence.requireFullyRead(seq);
    }

    private static G1Point readG1(ByteReader seq, String name) {
        ByteSlice value = Asn1BitString.readOctets(seq);
        if (value.length() != Sm9Encoding.G1_UNCOMPRESSED_SIZE) {
            throw new GmSSLException("Invalid SM9 key exchange " + name + " encoding");
        }
        return Sm9Encoding.g1FromBytes(value.data(), value.offset());
    }

    private static G2Point readG2(ByteReader seq, String name) {
        ByteSlice value = Asn1BitString.readOctets(seq);
        if (value.length() != Sm9Encoding.G2_UNCOMPRESSED_SIZE) {
            throw new GmSSLException("Invalid SM9 key exchange " + name + " encoding");
        }
        return Sm9Encoding.g2FromBytes(value.data(), value.offset());
    }

    private static Uint256 uint256FromUnsignedBytes(byte[] value, String name) {
        if (value == null || value.length == 0) {
            throw new GmSSLException("Invalid SM9 key exchange " + name);
        }
        if (value.length > Sm9Encoding.SCALAR_SIZE) {
            throw new GmSSLException("SM9 key exchange " + name + " is too large");
        }
        byte[] buf = new byte[Sm9Encoding.SCALAR_SIZE];
        try {
            System.arraycopy(value, 0, buf, Sm9Encoding.SCALAR_SIZE - value.length, value.length);
            return Uint256.fromBytes(buf);
        } finally {
            Bytes.clear(buf);
        }
    }

    private static void requireKeyInfoVersion(PrivateKeyInfo info) {
        if (info.getVersion() != PrivateKeyInfo.VERSION_V1) {
            throw new GmSSLException("Unsupported SM9 key exchange key info version");
        }
    }

    private static void requireMasterKeyInfoAlgorithm(AlgorithmIdentifier algorithm, String name) {
        if (algorithm == null || !ObjectIdentifierTag.SM9_OID.equals(algorithm.getAlgorithm())) {
            throw new GmSSLException("Invalid " + name + " algorithm OID");
        }
        if (!ObjectIdentifierTag.SM9_KEY_EXCHANGE_OID.equals(
                algorithm.readOidFromParameter(name + " parameters"))) {
            throw new GmSSLException("Invalid " + name + " parameters OID");
        }
    }

    private static void requirePrivateKeyInfoAlgorithm(AlgorithmIdentifier algorithm, String name) {
        if (algorithm == null || !ObjectIdentifierTag.SM9_KEY_EXCHANGE_OID.equals(algorithm.getAlgorithm())) {
            throw new GmSSLException("Invalid " + name + " algorithm OID");
        }
        if (algorithm.hasParameters()) {
            throw new GmSSLException("Unexpected " + name + " parameters");
        }
    }
}
