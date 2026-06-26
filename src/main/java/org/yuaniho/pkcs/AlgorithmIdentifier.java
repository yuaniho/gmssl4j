package org.yuaniho.pkcs;

import org.yuaniho.asn1.Asn1ObjectIdentifier;
import org.yuaniho.asn1.Asn1Sequence;
import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.ObjectIdentifier;

public final class AlgorithmIdentifier {
    private final ObjectIdentifier algorithm;
    private final byte[] parameters;

    public AlgorithmIdentifier(ObjectIdentifier algorithm, byte[] parameters) {
        if (algorithm == null) {
            throw new GmSSLException("Algorithm cannot be null");
        }
        this.algorithm = algorithm;
        this.parameters = parameters == null ? null : parameters.clone();
    }

    public ObjectIdentifier getAlgorithm() {
        return algorithm;
    }

    public byte[] getParameters() {
        return parameters == null ? null : parameters.clone();
    }

    public boolean hasParameters() {
        return parameters != null;
    }

    public ByteReader parametersReader() {
        if (parameters == null) {
            throw new GmSSLException("Algorithm parameters are absent");
        }
        return new ByteReader(parameters);
    }

    public int encodedSize() {
        return encodedSize(algorithm, parameters);
    }

    private static int contentSize(ObjectIdentifier algorithm, byte[] parameters) {
        if (algorithm == null) {
            throw new GmSSLException("Algorithm cannot be null");
        }

        int len = Asn1ObjectIdentifier.encodedSize(algorithm);
        if (parameters != null) {
            len += parameters.length;
        }
        return len;
    }

    public static int encodedSize(ObjectIdentifier algorithm, byte[] parameters) {
        return Asn1Sequence.encodedSize(contentSize(algorithm, parameters));
    }

    public static void write(
            ObjectIdentifier algorithm,
            byte[] parameters,
            ByteWriter writer) {
        if (writer == null) {
            throw new GmSSLException("Output byte-writer cannot be null");
        }

        int contentLen = contentSize(algorithm, parameters);

        Asn1Sequence.writeHeader(contentLen, writer);
        Asn1ObjectIdentifier.write(algorithm, writer);

        if (parameters != null) {
            writer.writeBytes(parameters);
        }
    }

    public void write(ByteWriter writer) {
        write(algorithm, parameters, writer);
    }

    public byte[] getEncoded() {
        return encode(algorithm, parameters);
    }

    public static void encode(
            ObjectIdentifier algorithm,
            byte[] parameters,
            byte[] buffer,
            int offset) {
        if (buffer == null) {
            throw new GmSSLException("Output buffer cannot be null");
        }

        int size = encodedSize(algorithm, parameters);
        Bytes.checkRange(buffer, offset, size);
        ByteWriter writer = new ByteWriter(buffer, offset, size);
        write(algorithm, parameters, writer);
        writer.requireFullyWritten();
    }

    public static byte[] encode(ObjectIdentifier algorithm, byte[] parameters) {
        byte[] buffer = new byte[encodedSize(algorithm, parameters)];
        encode(algorithm, parameters, buffer, 0);
        return buffer;
    }

    public static AlgorithmIdentifier read(ByteReader reader) {
        if (reader == null) {
            throw new GmSSLException("Input byte-reader cannot be null");
        }

        ByteReader seq = Asn1Sequence.read(reader);
        ObjectIdentifier algorithm = Asn1ObjectIdentifier.read(seq);

        byte[] parameters = null;
        if (seq.hasRemaining()) {
            ByteSlice slice = seq.readSlice(seq.remaining());
            parameters = slice.copy();
        }

        seq.requireFullyRead();
        return new AlgorithmIdentifier(algorithm, parameters);
    }

    public static byte[] encodeOidToParameter(ObjectIdentifier oid) {
        if (oid == null) {
            throw new GmSSLException("OID parameter cannot be null");
        }

        byte[] output = new byte[Asn1ObjectIdentifier.encodedSize(oid)];
        ByteWriter out = new ByteWriter(output);

        Asn1ObjectIdentifier.write(oid, out);

        out.requireFullyWritten();
        return output;
    }

    public ObjectIdentifier readOidFromParameter(String name) {
        if (parameters == null) {
            throw new GmSSLException("Missing " + name);
        }

        ByteReader in = new ByteReader(parameters);
        ObjectIdentifier oid = Asn1ObjectIdentifier.read(in);
        in.requireFullyRead();

        return oid;
    }
}