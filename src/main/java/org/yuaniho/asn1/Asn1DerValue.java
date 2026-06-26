package org.yuaniho.asn1;

import org.yuaniho.core.ByteSlice;

/**
 * zero-copy view of DER tag and value
 */
public record Asn1DerValue(
        int tag,
        ByteSlice value
) {
}
