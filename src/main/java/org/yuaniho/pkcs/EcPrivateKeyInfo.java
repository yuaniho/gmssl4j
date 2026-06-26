package org.yuaniho.pkcs;

import org.yuaniho.asn1.Asn1BitString;
import org.yuaniho.asn1.Asn1Der;
import org.yuaniho.asn1.Asn1Integer;
import org.yuaniho.asn1.Asn1OctetString;
import org.yuaniho.asn1.Asn1Sequence;
import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;

public final class EcPrivateKeyInfo {
    public static final int VERSION_V1 = 1;

    private final int version;
    private final byte[] privateKey;
    private final byte[] parameters;
    private final byte[] publicKey;

    public EcPrivateKeyInfo(
            int version,
            byte[] privateKey,
            byte[] parameters,
            byte[] publicKey) {
        this(
                version,
                slice(privateKey, "EC private key cannot be empty"),
                sliceIfPresent(parameters, "EC private key parameters cannot be empty"),
                sliceIfPresent(publicKey, "EC public key cannot be empty"));
    }

    public EcPrivateKeyInfo(
            int version,
            ByteSlice privateKey,
            ByteSlice parameters,
            ByteSlice publicKey) {
        checkPrivateKey(privateKey);
        checkOptional(parameters, "EC private key parameters cannot be empty");
        checkOptional(publicKey, "EC public key cannot be empty");

        this.version = version;
        this.privateKey = privateKey.copy();
        this.parameters = parameters == null ? null : parameters.copy();
        this.publicKey = publicKey == null ? null : publicKey.copy();
    }

    public int getVersion() {
        return version;
    }

    public byte[] getPrivateKey() {
        return privateKey.clone();
    }

    public byte[] getParameters() {
        return parameters == null ? null : parameters.clone();
    }

    public byte[] getPublicKey() {
        return publicKey == null ? null : publicKey.clone();
    }

    public boolean hasParameters() {
        return parameters != null;
    }

    public boolean hasPublicKey() {
        return publicKey != null;
    }

    public int encodedSize() {
        return encodedSize(
                version,
                privateKey.length,
                parameters == null ? 0 : parameters.length,
                publicKey == null ? 0 : publicKey.length);
    }

    public byte[] getEncoded() {
        byte[] output = new byte[encodedSize()];
        ByteWriter out = new ByteWriter(output);

        write(out);

        out.requireFullyWritten();
        return output;
    }

    public void write(ByteWriter out) {
        write(
                version,
                new ByteSlice(privateKey, 0, privateKey.length),
                parameters == null ? null : new ByteSlice(parameters, 0, parameters.length),
                publicKey == null ? null : new ByteSlice(publicKey, 0, publicKey.length),
                out);
    }

    public static int encodedSize(
            int version,
            int privateKeyLen,
            int parametersLen,
            int publicKeyLen) {
        if (privateKeyLen <= 0) {
            throw new GmSSLException("Invalid EC private key length");
        }
        if (parametersLen < 0) {
            throw new GmSSLException("Invalid EC private key parameters length");
        }
        if (publicKeyLen < 0) {
            throw new GmSSLException("Invalid EC public key length");
        }

        int parametersExplicitLen = parametersLen == 0
                ? 0
                : Asn1Der.encodedSizeOfExplicit(0, parametersLen);
        int publicKeyBitStringLen = publicKeyLen == 0
                ? 0
                : Asn1BitString.encodedSizeOfOctets(publicKeyLen);
        int publicKeyExplicitLen = publicKeyLen == 0
                ? 0
                : Asn1Der.encodedSizeOfExplicit(1, publicKeyBitStringLen);

        int contentLen =
                Asn1Integer.encodedSizeOfInt(version)
                        + Asn1OctetString.encodedSize(privateKeyLen)
                        + parametersExplicitLen
                        + publicKeyExplicitLen;

        return Asn1Sequence.encodedSize(contentLen);
    }

    public static int encodedSize(
            int version,
            ByteSlice privateKey,
            ByteSlice parameters,
            ByteSlice publicKey) {
        checkPrivateKey(privateKey);
        checkOptional(parameters, "EC private key parameters cannot be empty");
        checkOptional(publicKey, "EC public key cannot be empty");

        return encodedSize(
                version,
                privateKey.length(),
                parameters == null ? 0 : parameters.length(),
                publicKey == null ? 0 : publicKey.length());
    }

    public static byte[] encode(
            int version,
            ByteSlice privateKey,
            ByteSlice parameters,
            ByteSlice publicKey) {
        byte[] output = new byte[encodedSize(version, privateKey, parameters, publicKey)];
        ByteWriter out = new ByteWriter(output);

        write(version, privateKey, parameters, publicKey, out);

        out.requireFullyWritten();
        return output;
    }

    public static int encode(
            int version,
            ByteSlice privateKey,
            ByteSlice parameters,
            ByteSlice publicKey,
            byte[] output,
            int offset) {
        int size = encodedSize(version, privateKey, parameters, publicKey);
        Bytes.checkRange(output, offset, size);

        ByteWriter out = new ByteWriter(output, offset, size);
        write(version, privateKey, parameters, publicKey, out);
        out.requireFullyWritten();

        return size;
    }

    public static void write(
            int version,
            ByteSlice privateKey,
            ByteSlice parameters,
            ByteSlice publicKey,
            ByteWriter out) {
        checkPrivateKey(privateKey);
        checkOptional(parameters, "EC private key parameters cannot be empty");
        checkOptional(publicKey, "EC public key cannot be empty");
        if (out == null) {
            throw new GmSSLException("Output byte-writer cannot be null");
        }

        int parametersExplicitLen = parameters == null
                ? 0
                : Asn1Der.encodedSizeOfExplicit(0, parameters.length());
        int publicKeyBitStringLen = publicKey == null
                ? 0
                : Asn1BitString.encodedSizeOfOctets(publicKey.length());
        int publicKeyExplicitLen = publicKey == null
                ? 0
                : Asn1Der.encodedSizeOfExplicit(1, publicKeyBitStringLen);

        int contentLen =
                Asn1Integer.encodedSizeOfInt(version)
                        + Asn1OctetString.encodedSize(privateKey.length())
                        + parametersExplicitLen
                        + publicKeyExplicitLen;

        Asn1Sequence.writeHeader(contentLen, out);
        Asn1Integer.writeInt(version, out);
        Asn1OctetString.write(privateKey, out);

        if (parameters != null) {
            writeParameters(parameters, out);
        }

        if (publicKey != null) {
            writePublicKey(publicKey, out);
        }
    }

    public static void writePrefix(
            int version,
            int privateKeyLen,
            int parametersLen,
            int publicKeyLen,
            ByteWriter out) {
        if (out == null) {
            throw new GmSSLException("Output byte-writer cannot be null");
        }

        if (privateKeyLen <= 0) {
            throw new GmSSLException("Invalid EC private key length");
        }
        if (parametersLen < 0) {
            throw new GmSSLException("Invalid EC private key parameters length");
        }
        if (publicKeyLen < 0) {
            throw new GmSSLException("Invalid EC public key length");
        }

        int parametersExplicitLen = parametersLen == 0
                ? 0
                : Asn1Der.encodedSizeOfExplicit(0, parametersLen);
        int publicKeyBitStringLen = publicKeyLen == 0
                ? 0
                : Asn1BitString.encodedSizeOfOctets(publicKeyLen);
        int publicKeyExplicitLen = publicKeyLen == 0
                ? 0
                : Asn1Der.encodedSizeOfExplicit(1, publicKeyBitStringLen);

        int contentLen =
                Asn1Integer.encodedSizeOfInt(version)
                        + Asn1OctetString.encodedSize(privateKeyLen)
                        + parametersExplicitLen
                        + publicKeyExplicitLen;

        Asn1Sequence.writeHeader(contentLen, out);
        Asn1Integer.writeInt(version, out);
        Asn1OctetString.writeHeader(privateKeyLen, out);
    }

    public static void writeParameters(ByteSlice parameters, ByteWriter out) {
        checkOptional(parameters, "EC private key parameters cannot be empty");
        if (parameters == null) {
            return;
        }
        if (out == null) {
            throw new GmSSLException("Output byte-writer cannot be null");
        }

        Asn1Der.writeExplicitHeader(0, parameters.length(), out);
        out.writeSlice(parameters);
    }

    public static void writePublicKey(ByteSlice publicKey, ByteWriter out) {
        checkOptional(publicKey, "EC public key cannot be empty");
        if (publicKey == null) {
            return;
        }
        if (out == null) {
            throw new GmSSLException("Output byte-writer cannot be null");
        }

        Asn1Der.writeExplicitHeader(1, Asn1BitString.encodedSizeOfOctets(publicKey.length()), out);
        Asn1BitString.writeOctets(publicKey, out);
    }

    public static void writePublicKeyPrefix(int publicKeyLen, ByteWriter out) {
        if (publicKeyLen <= 0) {
            throw new GmSSLException("Invalid EC public key length");
        }
        if (out == null) {
            throw new GmSSLException("Output byte-writer cannot be null");
        }

        int publicKeyBitStringLen = Asn1BitString.encodedSizeOfOctets(publicKeyLen);
        Asn1Der.writeExplicitHeader(1, publicKeyBitStringLen, out);
        Asn1BitString.writeOctetsHeader(publicKeyLen, out);
    }

    public static EcPrivateKeyInfoView readView(ByteReader in) {
        if (in == null) {
            throw new GmSSLException("Input byte-reader cannot be null");
        }

        ByteReader seq = Asn1Sequence.read(in);

        int version = Asn1Integer.readInt(seq);
        ByteSlice privateKey = Asn1OctetString.read(seq);
        if (privateKey.isEmpty()) {
            throw new GmSSLException("EC private key cannot be empty");
        }

        ByteReader parametersExplicit = Asn1Der.readExplicitIfPresent(seq, 0);
        ByteSlice parameters = null;
        if (parametersExplicit != null) {
            parameters = new ByteSlice(
                    parametersExplicit.array(),
                    parametersExplicit.start(),
                    parametersExplicit.end() - parametersExplicit.start());
        }

        ByteReader publicKeyExplicit = Asn1Der.readExplicitIfPresent(seq, 1);
        ByteSlice publicKey = null;
        if (publicKeyExplicit != null) {
            publicKey = Asn1BitString.readOctets(publicKeyExplicit);
            publicKeyExplicit.requireFullyRead();
        }

        Asn1Sequence.requireFullyRead(seq);

        return new EcPrivateKeyInfoView(version, privateKey, parameters, publicKey);
    }

    public static EcPrivateKeyInfo read(ByteReader in) {
        EcPrivateKeyInfoView view = readView(in);

        return new EcPrivateKeyInfo(
                view.version(),
                view.privateKey(),
                view.parameters(),
                view.publicKey());
    }

    public static EcPrivateKeyInfo decode(byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null EC private key encoding");
        }

        return decode(input, 0, input.length);
    }

    public static EcPrivateKeyInfo decode(byte[] input, int offset, int length) {
        Bytes.checkRange(input, offset, length);

        ByteReader in = new ByteReader(input, offset, length);
        EcPrivateKeyInfo info = read(in);
        in.requireFullyRead();

        return info;
    }

    private static ByteSlice slice(byte[] value, String message) {
        if (value == null || value.length == 0) {
            throw new GmSSLException(message);
        }

        return new ByteSlice(value, 0, value.length);
    }

    private static ByteSlice sliceIfPresent(byte[] value, String message) {
        if (value == null) {
            return null;
        }
        if (value.length == 0) {
            throw new GmSSLException(message);
        }

        return new ByteSlice(value, 0, value.length);
    }

    private static void checkPrivateKey(ByteSlice privateKey) {
        if (privateKey == null || privateKey.isEmpty()) {
            throw new GmSSLException("EC private key cannot be empty");
        }
    }

    private static void checkOptional(ByteSlice value, String message) {
        if (value != null && value.isEmpty()) {
            throw new GmSSLException(message);
        }
    }
}
