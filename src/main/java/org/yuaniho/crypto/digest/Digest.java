package org.yuaniho.crypto.digest;

import org.yuaniho.core.ByteSlice;
import org.yuaniho.core.GmSSLException;

/**
 * digest algorithm interface, used to constrain the methods that digest algorithm should have
 */
public interface Digest {

    /**
     * get metadata of this digest algorithm
     *
     * @return a digest metadata object
     */
    DigestMeta meta();

    /**
     * update this digest with input byte array range
     *
     * @param input the input byte array
     * @param offset the start offset
     * @param length the number of bytes to update
     */
    void update(byte[] input, int offset, int length);

    /**
     * update this digest with input byte array
     *
     * @param input the input byte array
     */
    default void update(byte[] input) {
        update(input, 0, input.length);
    }

    /**
     * update this digest with input byte slice
     *
     * @param input the input byte slice
     */
    default void update(ByteSlice input) {
        update(input.data(), input.offset(), input.length());
    }

    /**
     * finish this digest and return the digest value
     *
     * @return the digest value, a byte array
     */
    default byte[] doFinal() {
        byte[] output = new byte[meta().digestSize()];
        doFinal(output, 0);
        return output;
    }

    /**
     * finish this digest and write the digest value into output byte array
     *
     * @param output the output byte array
     * @param offset the start offset in the output byte array
     * @return the number of bytes written
     */
    int doFinal(byte[] output, int offset);

    /**
     * reset this digest state
     */
    void reset();

    /**
     * check whether this digest can copy state from source digest
     *
     * @param source the source digest object
     * @return true if this digest can copy state from source digest
     */
    default boolean canCopyStateFrom(Digest source) {
        return false;
    }

    /**
     * copy source digest state into this digest object
     *
     * @param source the source digest object
     * @throws GmSSLException if source digest state can not be copied into this digest
     */
    default void copyStateFrom(Digest source) {
        throw new GmSSLException("Unsupported digest state copy");
    }

    /**
     * copy this digest state
     *
     * @return a new digest object with same internal state
     */
    Digest copy();
}
