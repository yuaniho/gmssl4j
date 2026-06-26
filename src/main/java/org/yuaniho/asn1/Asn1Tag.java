package org.yuaniho.asn1;

/**
 * asn1 tag constant table
 */
public final class Asn1Tag {
    public static final int ASN1_TAG_UNIVERSAL = 0x00;
    public static final int ASN1_TAG_APPLICATION = 0x40;
    public static final int ASN1_TAG_CONTENT_SPECIFIC = 0x80;
    public static final int ASN1_TAG_PRIVATE = 0xC0;
    public static final int ASN1_TAG_PRIMITIVE = 0x00;
    public static final int ASN1_TAG_CONSTRUCTED = 0x20;
    public static final int ASN1_TAG_END_OF_CONTENTS = 0;
    public static final int ASN1_TAG_BOOLEAN = 1;
    public static final int ASN1_TAG_INTEGER = 2;
    public static final int ASN1_TAG_BIT_STRING = 3;
    public static final int ASN1_TAG_OCTET_STRING = 4;
    public static final int ASN1_TAG_NULL = 5;
    public static final int ASN1_TAG_OBJECT_IDENTIFIER = 6;
    public static final int ASN1_TAG_ObjectDescriptor = 7;
    public static final int ASN1_TAG_EXTERNAL = 8;
    public static final int ASN1_TAG_REAL = 9;
    public static final int ASN1_TAG_ENUMERATED = 10;
    public static final int ASN1_TAG_EMBEDDED = 11;
    public static final int ASN1_TAG_UTF8String = 12;
    public static final int ASN1_TAG_RELATIVE_OID = 13;
    public static final int ASN1_TAG_NumericString = 18; // 0x12
    public static final int ASN1_TAG_PrintableString = 19; // 0x13, printable subset of ascii
    public static final int ASN1_TAG_TeletexString = 20; // 0x14, T61String
    public static final int ASN1_TAG_VideotexString = 21; // 0x15
    public static final int ASN1_TAG_IA5String = 22; // 0x16, 7-bit ascii
    public static final int ASN1_TAG_UTCTime = 23; // 0x17
    public static final int ASN1_TAG_GeneralizedTime = 24; // 0x18
    public static final int ASN1_TAG_GraphicString = 25; // 0x19
    public static final int ASN1_TAG_VisibleString = 26; // 0x1a
    public static final int ASN1_TAG_GeneralString = 27; // 0x1b
    public static final int ASN1_TAG_UniversalString = 28; // 0x1c
    public static final int ASN1_TAG_CHARACTER_STRING = 29; // 0x1d
    public static final int ASN1_TAG_BMPString = 30; // 0x1e, 2-byte unicode with zeros
    public static final int ASN1_TAG_SEQUENCE = 0x30;
    public static final int ASN1_TAG_SET = 0x31;
    public static final int ASN1_TAG_EXPLICIT = 0xa0;
}
