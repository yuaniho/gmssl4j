package org.yuaniho.asn1;

import org.yuaniho.core.ByteSlice;

/**
 * zero-copy view of DER TLV object
 *
 * @param tag the DER tag
 * @param value the DER value field
 * @param encoded the complete DER TLV object, including tag, length and value fields
 */
public record Asn1DerTlv(
        int tag,
        ByteSlice value,
        ByteSlice encoded
) {
}
