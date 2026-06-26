package org.yuaniho.asn1;

import org.yuaniho.core.GmSSLException;

import static org.yuaniho.asn1.Asn1Tag.*;

/**
 * ASN.1 tag util
 */
public final class Asn1TagUtil {
    private static final String[] TAG_INDEX = {
            "[0]",  "[1]",  "[2]",  "[3]",  "[4]",  "[5]",  "[6]",  "[7]",
            "[8]",  "[9]",  "[10]", "[11]", "[12]", "[13]", "[14]", "[15]",
            "[16]", "[17]", "[18]", "[19]", "[20]", "[21]", "[22]", "[23]",
            "[24]", "[25]", "[26]", "[27]", "[28]", "[29]", "[30]", "[31]",
    };

    private Asn1TagUtil() {}

    /**
     * get ASN.1 tag name.
     *
     * @param tag the ASN.1 tag
     * @return the ASN.1 tag name
     * @throws GmSSLException if tag is invalid or unsupported
     */
    public static String tagName(int tag) {
        checkTag(tag);

        switch (tag & 0xc0) {
            case ASN1_TAG_CONTENT_SPECIFIC:
                return TAG_INDEX[tag & 0x1f];
            case ASN1_TAG_APPLICATION:
                return "Application";
            case ASN1_TAG_PRIVATE:
                return "Private";
        }

        return switch (tag) {
            case ASN1_TAG_BOOLEAN -> "BOOLEAN";
            case ASN1_TAG_INTEGER -> "INTEGER";
            case ASN1_TAG_BIT_STRING -> "BIT STRING";
            case ASN1_TAG_OCTET_STRING -> "OCTET STRING";
            case ASN1_TAG_NULL -> "NULL";
            case ASN1_TAG_OBJECT_IDENTIFIER -> "OBJECT IDENTIFIER";
            case ASN1_TAG_ObjectDescriptor -> "ObjectDescriptor";
            case ASN1_TAG_EXTERNAL -> "EXTERNAL";
            case ASN1_TAG_REAL -> "REAL";
            case ASN1_TAG_ENUMERATED -> "ENUMERATED";
            case ASN1_TAG_EMBEDDED -> "EMBEDDED";
            case ASN1_TAG_UTF8String -> "UTF8String";
            case ASN1_TAG_RELATIVE_OID -> "RELATIVE_OID";
            case ASN1_TAG_NumericString -> "NumericString";
            case ASN1_TAG_PrintableString -> "PrintableString";
            case ASN1_TAG_TeletexString -> "TeletexString";
            case ASN1_TAG_VideotexString -> "VideotexString";
            case ASN1_TAG_IA5String -> "IA5String";
            case ASN1_TAG_UTCTime -> "UTCTime";
            case ASN1_TAG_GeneralizedTime -> "GeneralizedTime";
            case ASN1_TAG_GraphicString -> "GraphicString";
            case ASN1_TAG_VisibleString -> "VisibleString";
            case ASN1_TAG_GeneralString -> "GeneralString";
            case ASN1_TAG_UniversalString -> "UniversalString";
            case ASN1_TAG_CHARACTER_STRING -> "CHARACTER STRING";
            case ASN1_TAG_BMPString -> "BMPString";
            case ASN1_TAG_SEQUENCE -> "SEQUENCE";
            case ASN1_TAG_SET -> "SET";
            case ASN1_TAG_EXPLICIT -> "EXPLICIT";
            default -> throw new GmSSLException("Unsupported ASN.1 tag");
        };
    }

    /**
     * check whether the ASN.1 tag is a C string tag.
     *
     * @param tag the ASN.1 tag
     * @return true if the tag is a C string tag
     * @throws GmSSLException if tag is invalid
     */
    public static boolean isCString(int tag) {
        checkTag(tag);

        return switch (tag) {
            case ASN1_TAG_UTF8String,
                    ASN1_TAG_NumericString,
                    ASN1_TAG_PrintableString,
                    ASN1_TAG_TeletexString,
                    ASN1_TAG_IA5String,
                    ASN1_TAG_GeneralString -> true;
            default -> false;
        };
    }

    private static void checkTag(int tag) {
        if (tag < 0 || tag > 0xff) {
            throw new GmSSLException("Invalid ASN.1 tag");
        }
    }
}
