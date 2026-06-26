package org.yuaniho.tag;

/**
 * cipher mode and padding tag table
 */
public final class ModeTag {
    private ModeTag() {}

    /**
     * AES cipher mode and padding tag table
     */
    public static final class Block {
        private Block() {}

        public static final String ECB = "ECB";
        public static final String CBC = "CBC";
        public static final String CTR = "CTR";
        public static final String OFB = "OFB";
        public static final String CFB = "CFB";
        public static final String GCM = "GCM";
        public static final String CCM = "CCM";
        public static final String NO_PADDING = "NoPadding";
        public static final String PKCS7_PADDING = "PKCS7Padding";
    }
}
