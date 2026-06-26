package org.yuaniho.version;

public final class Version {
    private static final int GMSSL_VERSION_NUM = 30103;
    private static final String GMSSL_VERSION_STRING = "GmSSL 3.1.3 Dev";

    private Version() {}

    public static int getGmsslVersionNum() {
        return GMSSL_VERSION_NUM;
    }

    public static String getGmsslVersionString() {
        return GMSSL_VERSION_STRING;
    }
}
