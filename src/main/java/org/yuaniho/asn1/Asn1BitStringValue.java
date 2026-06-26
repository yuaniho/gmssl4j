package org.yuaniho.asn1;

import org.yuaniho.core.ByteSlice;

/**
 * zero-copy view of DER BIT STRING
 */
public record Asn1BitStringValue(
        ByteSlice data,
        int nbits
) {
}
