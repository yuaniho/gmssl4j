package org.yuaniho.sm2.expand.elgamal;

import org.yuaniho.asn1.Asn1OctetString;
import org.yuaniho.asn1.Asn1Sequence;
import org.yuaniho.core.ByteReader;
import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.ByteWriter;
import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.ec.EcCurve;
import org.yuaniho.crypto.ec.EcDraft;
import org.yuaniho.crypto.ec.EcPoint;
import org.yuaniho.crypto.ec.EcPointUtil;
import org.yuaniho.sm2.curve.Sm2Curve;

public final class Sm2ElGamalCiphertextUtil {
    private Sm2ElGamalCiphertextUtil() {}

    public static int encodedDerSize(Sm2ElGamalCiphertext ciphertext) {
        if (ciphertext == null) {
            throw new GmSSLException("Null SM2 ElGamal ciphertext");
        }

        int contentLen = Asn1OctetString.encodedSize(EcPointUtil.UNCOMPRESSED_SIZE) * 2;
        return Asn1Sequence.encodedSize(contentLen);
    }

    public static byte[] encodeDer(Sm2ElGamalCiphertext ciphertext) {
        byte[] output = new byte[encodedDerSize(ciphertext)];
        encodeDer(ciphertext, output, 0);
        return output;
    }

    public static int encodeDer(Sm2ElGamalCiphertext ciphertext, byte[] output, int offset) {
        if (ciphertext == null) {
            throw new GmSSLException("Null SM2 ElGamal ciphertext");
        }

        int size = encodedDerSize(ciphertext);
        Bytes.checkRange(output, offset, size);

        EcDraft draft = new EcDraft();
        byte[] c1 = EcPointUtil.encodeUncompressed(ciphertext.curve(), ciphertext.c1Ref(), draft);
        byte[] c2 = EcPointUtil.encodeUncompressed(ciphertext.curve(), ciphertext.c2Ref(), draft);

        try {
            int contentLen = Asn1OctetString.encodedSize(c1.length) + Asn1OctetString.encodedSize(c2.length);
            ByteWriter out = new ByteWriter(output, offset, size);
            Asn1Sequence.writeHeader(contentLen, out);
            Asn1OctetString.write(c1, out);
            Asn1OctetString.write(c2, out);
            out.requireFullyWritten();
            return size;
        } finally {
            Bytes.clear(c1);
            Bytes.clear(c2);
            draft.clear();
        }
    }

    public static Sm2ElGamalCiphertext decodeDer(byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null SM2 ElGamal ciphertext encoding");
        }
        return decodeDer(Sm2Curve.curve(), input, 0, input.length);
    }

    public static Sm2ElGamalCiphertext decodeDer(EcCurve curve, byte[] input) {
        if (input == null) {
            throw new GmSSLException("Null SM2 ElGamal ciphertext encoding");
        }
        return decodeDer(curve, input, 0, input.length);
    }

    public static Sm2ElGamalCiphertext decodeDer(EcCurve curve, byte[] input, int offset, int length) {
        if (curve == null) {
            throw new GmSSLException("Null EC curve");
        }
        Bytes.checkRange(input, offset, length);

        ByteReader in = new ByteReader(input, offset, length);
        ByteReader seq = Asn1Sequence.read(in);
        ByteSlice c1Bytes = Asn1OctetString.read(seq);
        ByteSlice c2Bytes = Asn1OctetString.read(seq);

        if (c1Bytes.length() != EcPointUtil.UNCOMPRESSED_SIZE
                || c2Bytes.length() != EcPointUtil.UNCOMPRESSED_SIZE) {
            throw new GmSSLException("Invalid SM2 ElGamal ciphertext point encoding");
        }

        EcDraft draft = new EcDraft();
        EcPoint c1 = EcPoint.infinity();
        EcPoint c2 = EcPoint.infinity();

        try {
            EcPointUtil.decode(curve, c1Bytes, c1, draft);
            EcPointUtil.decode(curve, c2Bytes, c2, draft);
            Asn1Sequence.requireFullyRead(seq);
            in.requireFullyRead();
            return new Sm2ElGamalCiphertext(curve, c1, c2);
        } finally {
            c1.clear();
            c2.clear();
            draft.clear();
        }
    }
}
