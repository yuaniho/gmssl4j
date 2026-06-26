package org.yuaniho.pkcs;

import org.yuaniho.asn1.Asn1Integer;
import org.yuaniho.asn1.Asn1OctetString;
import org.yuaniho.asn1.Asn1Sequence;
import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;

public final class PrivateKeyInfo {
    public static final int VERSION_V1 = 0;

    private final int version;
    private final AlgorithmIdentifier algorithm;
    private final byte[] privateKey;

    public PrivateKeyInfo(int version, AlgorithmIdentifier algorithm, byte[] privateKey) {
        if (algorithm == null) {
            throw new GmSSLException("Private key algorithm cannot be null");
        }
        if (privateKey == null || privateKey.length == 0) {
            throw new GmSSLException("Private key cannot be empty");
        }

        this.version = version;
        this.algorithm = algorithm;
        this.privateKey = privateKey.clone();
    }

    public PrivateKeyInfo(int version, AlgorithmIdentifier algorithm, ByteSlice privateKey) {
        if (algorithm == null) {
            throw new GmSSLException("Private key algorithm cannot be null");
        }
        if (privateKey == null || privateKey.isEmpty()) {
            throw new GmSSLException("Private key cannot be empty");
        }

        this.version = version;
        this.algorithm = algorithm;
        this.privateKey = privateKey.copy();
    }

    public int getVersion() {
        return version;
    }

    public AlgorithmIdentifier getAlgorithm() {
        return algorithm;
    }

    public byte[] getPrivateKey() {
        return privateKey.clone();
    }

    public int encodedSize() {
        return encodedSize(version, algorithm, privateKey.length);
    }

    public byte[] getEncoded() {
        byte[] output = new byte[encodedSize()];
        ByteWriter out = new ByteWriter(output);

        write(out);

        out.requireFullyWritten();
        return output;
    }

    public void write(ByteWriter out) {
        write(version, algorithm, privateKey, out);
    }

    public static int encodedSize(
            int version,
            AlgorithmIdentifier algorithm,
            int privateKeyLen) {
        if (algorithm == null) {
            throw new GmSSLException("Private key algorithm cannot be null");
        }
        if (privateKeyLen <= 0) {
            throw new GmSSLException("Invalid private key length");
        }

        int contentLen =
                Asn1Integer.encodedSizeOfInt(version)
                        + algorithm.encodedSize()
                        + Asn1OctetString.encodedSize(privateKeyLen);

        return Asn1Sequence.encodedSize(contentLen);
    }

    public static int encodedSize(
            int version,
            AlgorithmIdentifier algorithm,
            byte[] privateKey) {
        if (privateKey == null || privateKey.length == 0) {
            throw new GmSSLException("Private key cannot be empty");
        }

        return encodedSize(version, algorithm, privateKey.length);
    }

    public static int encodedSize(
            int version,
            AlgorithmIdentifier algorithm,
            ByteSlice privateKey) {
        if (privateKey == null || privateKey.isEmpty()) {
            throw new GmSSLException("Private key cannot be empty");
        }

        return encodedSize(version, algorithm, privateKey.length());
    }

    public static byte[] encode(
            int version,
            AlgorithmIdentifier algorithm,
            byte[] privateKey) {
        byte[] output = new byte[encodedSize(version, algorithm, privateKey)];
        ByteWriter out = new ByteWriter(output);

        write(version, algorithm, privateKey, out);

        out.requireFullyWritten();
        return output;
    }

    public static byte[] encode(
            int version,
            AlgorithmIdentifier algorithm,
            ByteSlice privateKey) {
        byte[] output = new byte[encodedSize(version, algorithm, privateKey)];
        ByteWriter out = new ByteWriter(output);

        write(version, algorithm, privateKey, out);

        out.requireFullyWritten();
        return output;
    }

    public static int encode(
            int version,
            AlgorithmIdentifier algorithm,
            byte[] privateKey,
            byte[] output,
            int offset) {
        int size = encodedSize(version, algorithm, privateKey);
        Bytes.checkRange(output, offset, size);

        ByteWriter out = new ByteWriter(output, offset, size);
        write(version, algorithm, privateKey, out);
        out.requireFullyWritten();

        return size;
    }

    public static int encode(
            int version,
            AlgorithmIdentifier algorithm,
            ByteSlice privateKey,
            byte[] output,
            int offset) {
        int size = encodedSize(version, algorithm, privateKey);
        Bytes.checkRange(output, offset, size);

        ByteWriter out = new ByteWriter(output, offset, size);
        write(version, algorithm, privateKey, out);
        out.requireFullyWritten();

        return size;
    }

    public static void write(
            int version,
            AlgorithmIdentifier algorithm,
            byte[] privateKey,
            ByteWriter out) {
        if (algorithm == null) {
            throw new GmSSLException("Private key algorithm cannot be null");
        }
        if (privateKey == null || privateKey.length == 0) {
            throw new GmSSLException("Private key cannot be empty");
        }
        if (out == null) {
            throw new GmSSLException("Output byte-writer cannot be null");
        }

        int contentLen =
                Asn1Integer.encodedSizeOfInt(version)
                        + algorithm.encodedSize()
                        + Asn1OctetString.encodedSize(privateKey.length);

        Asn1Sequence.writeHeader(contentLen, out);
        Asn1Integer.writeInt(version, out);
        algorithm.write(out);
        Asn1OctetString.write(privateKey, out);
    }

    public static void writePrefix(
            int version,
            AlgorithmIdentifier algorithm,
            int privateKeyLen,
            ByteWriter out) {
        if (algorithm == null) {
            throw new GmSSLException("Private key algorithm cannot be null");
        }
        if (privateKeyLen <= 0) {
            throw new GmSSLException("Invalid private key length");
        }
        if (out == null) {
            throw new GmSSLException("Output byte-writer cannot be null");
        }

        int contentLen =
                Asn1Integer.encodedSizeOfInt(version)
                        + algorithm.encodedSize()
                        + Asn1OctetString.encodedSize(privateKeyLen);

        Asn1Sequence.writeHeader(contentLen, out);
        Asn1Integer.writeInt(version, out);
        algorithm.write(out);
        Asn1OctetString.writeHeader(privateKeyLen, out);
    }

    public static void write(
            int version,
            AlgorithmIdentifier algorithm,
            ByteSlice privateKey,
            ByteWriter out) {
        if (algorithm == null) {
            throw new GmSSLException("Private key algorithm cannot be null");
        }
        if (privateKey == null || privateKey.isEmpty()) {
            throw new GmSSLException("Private key cannot be empty");
        }
        if (out == null) {
            throw new GmSSLException("Output byte-writer cannot be null");
        }

        int contentLen =
                Asn1Integer.encodedSizeOfInt(version)
                        + algorithm.encodedSize()
                        + Asn1OctetString.encodedSize(privateKey.length());

        Asn1Sequence.writeHeader(contentLen, out);
        Asn1Integer.writeInt(version, out);
        algorithm.write(out);
        Asn1OctetString.write(privateKey, out);
    }

    public static PrivateKeyInfoView readView(ByteReader in) {
        if (in == null) {
            throw new GmSSLException("Input byte-reader cannot be null");
        }

        ByteReader seq = Asn1Sequence.read(in);

        int version = Asn1Integer.readInt(seq);
        AlgorithmIdentifier algorithm = AlgorithmIdentifier.read(seq);
        ByteSlice privateKeySlice = Asn1OctetString.read(seq);

        if (privateKeySlice.isEmpty()) {
            throw new GmSSLException("Private key cannot be empty");
        }

        Asn1Sequence.requireFullyRead(seq);

        return new PrivateKeyInfoView(version, algorithm, privateKeySlice);
    }

    public static PrivateKeyInfo read(ByteReader in) {
        PrivateKeyInfoView view = readView(in);

        return new PrivateKeyInfo(view.version(), view.algorithm(), view.privateKey());
    }

    public static PrivateKeyInfo decode(byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null PrivateKeyInfo encoding");
        }

        return decode(input, 0, input.length);
    }

    public static PrivateKeyInfo decode(byte[] input, int offset, int length) {
        Bytes.checkRange(input, offset, length);

        ByteReader in = new ByteReader(input, offset, length);
        PrivateKeyInfo info = read(in);
        in.requireFullyRead();

        return info;
    }
}
