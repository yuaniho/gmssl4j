package org.yuaniho.pkcs;

import org.yuaniho.asn1.Asn1BitString;
import org.yuaniho.asn1.Asn1Sequence;
import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;

public final class SubjectPublicKeyInfo {
    private final AlgorithmIdentifier algorithm;
    private final byte[] subjectPublicKey;

    public SubjectPublicKeyInfo(AlgorithmIdentifier algorithm, byte[] subjectPublicKey) {
        if (algorithm == null) {
            throw new GmSSLException("Subject public key algorithm cannot be null");
        }
        if (subjectPublicKey == null || subjectPublicKey.length == 0) {
            throw new GmSSLException("Subject public key cannot be empty");
        }

        this.algorithm = algorithm;
        this.subjectPublicKey = subjectPublicKey.clone();
    }

    public SubjectPublicKeyInfo(AlgorithmIdentifier algorithm, ByteSlice subjectPublicKey) {
        if (algorithm == null) {
            throw new GmSSLException("Subject public key algorithm cannot be null");
        }
        if (subjectPublicKey == null || subjectPublicKey.isEmpty()) {
            throw new GmSSLException("Subject public key cannot be empty");
        }

        this.algorithm = algorithm;
        this.subjectPublicKey = subjectPublicKey.copy();
    }

    public AlgorithmIdentifier getAlgorithm() {
        return algorithm;
    }

    public byte[] getSubjectPublicKey() {
        return subjectPublicKey.clone();
    }

    public int encodedSize() {
        return encodedSize(algorithm, subjectPublicKey.length);
    }

    public byte[] getEncoded() {
        byte[] output = new byte[encodedSize()];
        ByteWriter out = new ByteWriter(output);

        write(out);

        out.requireFullyWritten();
        return output;
    }

    public void write(ByteWriter out) {
        write(algorithm, subjectPublicKey, out);
    }

    public static int encodedSize(AlgorithmIdentifier algorithm, int subjectPublicKeyLen) {
        if (algorithm == null) {
            throw new GmSSLException("Subject public key algorithm cannot be null");
        }
        if (subjectPublicKeyLen <= 0) {
            throw new GmSSLException("Invalid subject public key length");
        }

        int contentLen =
                algorithm.encodedSize()
                        + Asn1BitString.encodedSizeOfOctets(subjectPublicKeyLen);

        return Asn1Sequence.encodedSize(contentLen);
    }

    public static int encodedSize(AlgorithmIdentifier algorithm, byte[] subjectPublicKey) {
        if (subjectPublicKey == null || subjectPublicKey.length == 0) {
            throw new GmSSLException("Subject public key cannot be empty");
        }

        return encodedSize(algorithm, subjectPublicKey.length);
    }

    public static int encodedSize(AlgorithmIdentifier algorithm, ByteSlice subjectPublicKey) {
        if (subjectPublicKey == null || subjectPublicKey.isEmpty()) {
            throw new GmSSLException("Subject public key cannot be empty");
        }

        return encodedSize(algorithm, subjectPublicKey.length());
    }

    public static byte[] encode(AlgorithmIdentifier algorithm, byte[] subjectPublicKey) {
        byte[] output = new byte[encodedSize(algorithm, subjectPublicKey)];
        ByteWriter out = new ByteWriter(output);

        write(algorithm, subjectPublicKey, out);

        out.requireFullyWritten();
        return output;
    }

    public static byte[] encode(AlgorithmIdentifier algorithm, ByteSlice subjectPublicKey) {
        byte[] output = new byte[encodedSize(algorithm, subjectPublicKey)];
        ByteWriter out = new ByteWriter(output);

        write(algorithm, subjectPublicKey, out);

        out.requireFullyWritten();
        return output;
    }

    public static int encode(
            AlgorithmIdentifier algorithm,
            byte[] subjectPublicKey,
            byte[] output,
            int offset) {
        int size = encodedSize(algorithm, subjectPublicKey);
        Bytes.checkRange(output, offset, size);

        ByteWriter out = new ByteWriter(output, offset, size);
        write(algorithm, subjectPublicKey, out);
        out.requireFullyWritten();

        return size;
    }

    public static int encode(
            AlgorithmIdentifier algorithm,
            ByteSlice subjectPublicKey,
            byte[] output,
            int offset) {
        int size = encodedSize(algorithm, subjectPublicKey);
        Bytes.checkRange(output, offset, size);

        ByteWriter out = new ByteWriter(output, offset, size);
        write(algorithm, subjectPublicKey, out);
        out.requireFullyWritten();

        return size;
    }

    public static void write(
            AlgorithmIdentifier algorithm,
            byte[] subjectPublicKey,
            ByteWriter out) {
        if (algorithm == null) {
            throw new GmSSLException("Subject public key algorithm cannot be null");
        }
        if (subjectPublicKey == null || subjectPublicKey.length == 0) {
            throw new GmSSLException("Subject public key cannot be empty");
        }
        if (out == null) {
            throw new GmSSLException("Output byte-writer cannot be null");
        }

        int contentLen =
                algorithm.encodedSize()
                        + Asn1BitString.encodedSizeOfOctets(subjectPublicKey.length);

        Asn1Sequence.writeHeader(contentLen, out);
        algorithm.write(out);
        Asn1BitString.writeOctets(subjectPublicKey, out);
    }

    public static void writePrefix(
            AlgorithmIdentifier algorithm,
            int subjectPublicKeyLen,
            ByteWriter out) {
        if (algorithm == null) {
            throw new GmSSLException("Subject public key algorithm cannot be null");
        }
        if (subjectPublicKeyLen <= 0) {
            throw new GmSSLException("Invalid subject public key length");
        }
        if (out == null) {
            throw new GmSSLException("Output byte-writer cannot be null");
        }

        int contentLen =
                algorithm.encodedSize()
                        + Asn1BitString.encodedSizeOfOctets(subjectPublicKeyLen);

        Asn1Sequence.writeHeader(contentLen, out);
        algorithm.write(out);
        Asn1BitString.writeOctetsHeader(subjectPublicKeyLen, out);
    }

    public static void write(
            AlgorithmIdentifier algorithm,
            ByteSlice subjectPublicKey,
            ByteWriter out) {
        if (algorithm == null) {
            throw new GmSSLException("Subject public key algorithm cannot be null");
        }
        if (subjectPublicKey == null || subjectPublicKey.isEmpty()) {
            throw new GmSSLException("Subject public key cannot be empty");
        }
        if (out == null) {
            throw new GmSSLException("Output byte-writer cannot be null");
        }

        int contentLen =
                algorithm.encodedSize()
                        + Asn1BitString.encodedSizeOfOctets(subjectPublicKey.length());

        Asn1Sequence.writeHeader(contentLen, out);
        algorithm.write(out);
        Asn1BitString.writeOctets(subjectPublicKey, out);
    }

    public static SubjectPublicKeyInfoView readView(ByteReader in) {
        if (in == null) {
            throw new GmSSLException("Input byte-reader cannot be null");
        }

        ByteReader seq = Asn1Sequence.read(in);

        AlgorithmIdentifier algorithm = AlgorithmIdentifier.read(seq);
        ByteSlice subjectPublicKeySlice = Asn1BitString.readOctets(seq);

        if (subjectPublicKeySlice.isEmpty()) {
            throw new GmSSLException("Subject public key cannot be empty");
        }

        Asn1Sequence.requireFullyRead(seq);

        return new SubjectPublicKeyInfoView(algorithm, subjectPublicKeySlice);
    }

    public static SubjectPublicKeyInfo read(ByteReader in) {
        SubjectPublicKeyInfoView view = readView(in);

        return new SubjectPublicKeyInfo(view.algorithm(), view.subjectPublicKey());
    }

    public static SubjectPublicKeyInfo decode(byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null SubjectPublicKeyInfo encoding");
        }

        return decode(input, 0, input.length);
    }

    public static SubjectPublicKeyInfo decode(byte[] input, int offset, int length) {
        Bytes.checkRange(input, offset, length);

        ByteReader in = new ByteReader(input, offset, length);
        SubjectPublicKeyInfo info = read(in);
        in.requireFullyRead();

        return info;
    }
}
