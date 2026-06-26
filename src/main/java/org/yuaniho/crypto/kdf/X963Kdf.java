package org.yuaniho.crypto.kdf;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.digest.Digest;
import org.yuaniho.crypto.digest.DigestMeta;
import org.yuaniho.crypto.digest.Digests;

/**
 * ANSI X9.63 key derivation function
 */
public final class X963Kdf {
    private X963Kdf() {
    }

    /**
     * derive key material with specified digest metadata
     *
     * @param digestMeta the digest metadata
     * @param z the shared secret
     * @param sharedInfo the optional shared information
     * @param length the output key material length in bytes
     * @return the output key material
     * @throws GmSSLException if input parameter is invalid
     */
    public static byte[] derive(DigestMeta digestMeta, byte[] z, byte[] sharedInfo, int length) {
        checkInput(digestMeta, z, length);

        byte[] output = new byte[length];
        derive(digestMeta, z, 0, z.length,
                sharedInfo, 0, sharedInfo == null ? 0 : sharedInfo.length,
                output, 0, length);
        return output;
    }

    /**
     * derive key material with specified digest metadata and write it into output
     *
     * @param digestMeta the digest metadata
     * @param z the shared secret
     * @param zOffset the start offset in shared secret
     * @param zLength the number of shared secret bytes
     * @param sharedInfo the optional shared information
     * @param sharedInfoOffset the start offset in shared information
     * @param sharedInfoLength the number of shared information bytes
     * @param output the output byte array
     * @param outputOffset the start offset in the output byte array
     * @param length the output key material length in bytes
     * @return the number of bytes written
     * @throws GmSSLException if input parameter is invalid
     */
    public static int derive(DigestMeta digestMeta,
                             byte[] z, int zOffset, int zLength,
                             byte[] sharedInfo, int sharedInfoOffset, int sharedInfoLength,
                             byte[] output, int outputOffset, int length) {
        checkInput(digestMeta, z, zOffset, zLength,
                sharedInfo, sharedInfoOffset, sharedInfoLength,
                output, outputOffset, length);

        byte[] counter = new byte[4];
        byte[] hash = new byte[digestMeta.digestSize()];
        Digest base = Digests.getDigester(digestMeta);
        Digest digest = null;
        base.update(z, zOffset, zLength);
        int offset = 0;
        int count = 1;

        try {
            while (offset < length) {
                putUint32(counter, count++);

                digest = resetDigest(digest, base);
                digest.update(counter);
                if (sharedInfoLength > 0) {
                    digest.update(sharedInfo, sharedInfoOffset, sharedInfoLength);
                }

                digest.doFinal(hash, 0);

                int copyLen = Math.min(hash.length, length - offset);
                System.arraycopy(hash, 0, output, outputOffset + offset, copyLen);
                offset += copyLen;
            }

            return offset;
        } finally {
            Bytes.clear(counter);
            Bytes.clear(hash);
        }
    }

    /**
     * derive key material with specified digest algorithm
     *
     * @param digestAlgorithm the digest algorithm name
     * @param z the shared secret
     * @param sharedInfo the optional shared information
     * @param length the output key material length in bytes
     * @return the output key material
     * @throws GmSSLException if input parameter is invalid
     */
    public static byte[] derive(String digestAlgorithm, byte[] z, byte[] sharedInfo, int length) {
        return derive(Digests.getDigester(digestAlgorithm).meta(), z, sharedInfo, length);
    }

    /**
     * derive key material with specified digest algorithm and write it into output
     *
     * @param digestAlgorithm the digest algorithm name
     * @param z the shared secret
     * @param sharedInfo the optional shared information
     * @param output the output byte array
     * @param outputOffset the start offset in the output byte array
     * @param length the output key material length in bytes
     * @return the number of bytes written
     * @throws GmSSLException if input parameter is invalid
     */
    public static int derive(String digestAlgorithm, byte[] z, byte[] sharedInfo,
                             byte[] output, int outputOffset, int length) {
        return derive(Digests.getDigester(digestAlgorithm).meta(), z, 0, z == null ? 0 : z.length,
                sharedInfo, 0, sharedInfo == null ? 0 : sharedInfo.length,
                output, outputOffset, length);
    }

    private static void checkInput(DigestMeta digestMeta, byte[] z, int length) {
        if (digestMeta == null || digestMeta.digestSize() <= 0) {
            throw new GmSSLException("Invalid X9.63 KDF digest metadata");
        }
        if (z == null) {
            throw new GmSSLException("Invalid X9.63 KDF shared secret");
        }
        if (length <= 0) {
            throw new GmSSLException("Invalid X9.63 KDF output length");
        }

        long blocks = ((long) length + digestMeta.digestSize() - 1) / digestMeta.digestSize();
        if (blocks > 0xffffffffL) {
            throw new GmSSLException("X9.63 KDF output length too large");
        }
    }

    private static void checkInput(DigestMeta digestMeta,
                                   byte[] z, int zOffset, int zLength,
                                   byte[] sharedInfo, int sharedInfoOffset, int sharedInfoLength,
                                   byte[] output, int outputOffset, int length) {
        checkInput(digestMeta, z, length);
        Bytes.checkRange(z, zOffset, zLength);
        Bytes.checkRange(output, outputOffset, length);

        if (sharedInfo == null) {
            if (sharedInfoOffset != 0 || sharedInfoLength != 0) {
                throw new GmSSLException("Invalid X9.63 KDF shared information");
            }
        } else {
            Bytes.checkRange(sharedInfo, sharedInfoOffset, sharedInfoLength);
        }
    }

    private static Digest resetDigest(Digest digest, Digest base) {
        if (digest != null && digest.canCopyStateFrom(base)) {
            digest.copyStateFrom(base);
            return digest;
        }

        return base.copy();
    }

    private static void putUint32(byte[] out, int value) {
        out[0] = (byte) (value >>> 24);
        out[1] = (byte) (value >>> 16);
        out[2] = (byte) (value >>> 8);
        out[3] = (byte) value;
    }
}
