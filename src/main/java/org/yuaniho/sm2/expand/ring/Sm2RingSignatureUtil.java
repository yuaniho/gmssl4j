package org.yuaniho.sm2.expand.ring;

import org.yuaniho.asn1.Asn1Integer;
import org.yuaniho.asn1.Asn1Sequence;
import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.math.Uint256;

public final class Sm2RingSignatureUtil {
    private Sm2RingSignatureUtil() {}

    public static int encodedDerSize(Sm2RingSignature signature) {
        if (signature == null) {
            throw new GmSSLException("Null SM2 ring signature");
        }

        int contentLen = Asn1Integer.encodedSize(signature.rRef().toBytes());
        for (int i = 0; i < signature.signerCount(); i++) {
            contentLen += Asn1Integer.encodedSize(signature.sRef(i).toBytes());
        }
        return Asn1Sequence.encodedSize(contentLen);
    }

    public static byte[] encodeDer(Sm2RingSignature signature) {
        byte[] output = new byte[encodedDerSize(signature)];
        encodeDer(signature, output, 0);
        return output;
    }

    public static int encodeDer(Sm2RingSignature signature, byte[] output, int offset) {
        if (signature == null) {
            throw new GmSSLException("Null SM2 ring signature");
        }

        int size = encodedDerSize(signature);
        Bytes.checkRange(output, offset, size);

        ByteWriter out = new ByteWriter(output, offset, size);
        int contentLen = Asn1Integer.encodedSize(signature.rRef().toBytes());
        for (int i = 0; i < signature.signerCount(); i++) {
            contentLen += Asn1Integer.encodedSize(signature.sRef(i).toBytes());
        }

        Asn1Sequence.writeHeader(contentLen, out);
        Asn1Integer.write(signature.rRef().toBytes(), out);
        for (int i = 0; i < signature.signerCount(); i++) {
            Asn1Integer.write(signature.sRef(i).toBytes(), out);
        }
        out.requireFullyWritten();
        return size;
    }

    public static Sm2RingSignature decodeDer(byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null SM2 ring signature encoding");
        }
        return decodeDer(input, 0, input.length);
    }

    public static Sm2RingSignature decodeDer(byte[] input, int offset, int length) {
        Bytes.checkRange(input, offset, length);

        ByteReader in = new ByteReader(input, offset, length);
        ByteReader seq = Asn1Sequence.read(in);
        Uint256 r = uint256FromUnsignedBytes(Asn1Integer.read(seq));
        Uint256[] s = new Uint256[Sm2RingSigner.MAX_SIGNERS];
        int count = 0;

        while (seq.hasRemaining()) {
            if (count == s.length) {
                throw new GmSSLException("Too many SM2 ring signature values");
            }
            s[count++] = uint256FromUnsignedBytes(Asn1Integer.read(seq));
        }
        if (count == 0) {
            throw new GmSSLException("Invalid SM2 ring signature");
        }

        Uint256[] values = new Uint256[count];
        System.arraycopy(s, 0, values, 0, count);
        Asn1Sequence.requireFullyRead(seq);
        in.requireFullyRead();
        return new Sm2RingSignature(r, values);
    }

    private static Uint256 uint256FromUnsignedBytes(byte[] value) {
        if (value == null || value.length == 0 || value.length > Uint256.BYTE_SIZE) {
            throw new GmSSLException("Invalid SM2 ring signature integer");
        }

        byte[] buf = new byte[Uint256.BYTE_SIZE];
        try {
            System.arraycopy(value, 0, buf, Uint256.BYTE_SIZE - value.length, value.length);
            return Uint256.fromBytes(buf);
        } finally {
            Bytes.clear(buf);
        }
    }
}
