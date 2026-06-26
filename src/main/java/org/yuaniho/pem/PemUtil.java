package org.yuaniho.pem;

import org.yuaniho.core.Base64Util;
import org.yuaniho.core.GmSSLException;

public final class PemUtil {
    private static final String BEGIN_PREFIX = "-----BEGIN ";
    private static final String END_PREFIX = "-----END ";
    private static final String BOUNDARY_SUFFIX = "-----";
    private static final char LINE_BREAK = '\n';

    private PemUtil() {}

    public static String encode(Pem pem) {
        if (pem == null) {
            throw new GmSSLException("Null PEM block");
        }
        return encode(pem.type(), pem.content());
    }

    public static String encode(String type, byte[] content) {
        String label = requireType(type);
        if (content == null) {
            throw new GmSSLException("Null PEM content");
        }

        StringBuilder out = new StringBuilder(encodedSize(label, content.length));
        out.append(BEGIN_PREFIX).append(label).append(BOUNDARY_SUFFIX).append(LINE_BREAK);
        out.append(Base64Util.encodeWithLineBreaks(content));
        out.append(END_PREFIX).append(label).append(BOUNDARY_SUFFIX).append(LINE_BREAK);
        return out.toString();
    }

    public static Pem decode(String pem) {
        if (pem == null) {
            throw new GmSSLException("Null PEM input");
        }

        String[] lines = pem.replace("\r\n", "\n").replace('\r', '\n').split("\n", -1);
        String type = null;
        StringBuilder base64 = new StringBuilder();
        boolean inBlock = false;
        boolean done = false;

        for (String rawLine : lines) {
            String line = rawLine.trim();

            if (!inBlock) {
                if (line.isEmpty()) {
                    continue;
                }
                if (done) {
                    throw new GmSSLException("Trailing data after PEM block");
                }
                if (!isBoundary(line, BEGIN_PREFIX)) {
                    throw new GmSSLException("Expected PEM begin boundary");
                }

                type = boundaryType(line, BEGIN_PREFIX);
                inBlock = true;
                continue;
            }

            if (isBoundary(line, END_PREFIX)) {
                String endType = boundaryType(line, END_PREFIX);
                if (!type.equals(endType)) {
                    throw new GmSSLException("PEM boundary type mismatch");
                }
                inBlock = false;
                done = true;
                continue;
            }

            if (isBoundary(line, BEGIN_PREFIX)) {
                throw new GmSSLException("Nested PEM block");
            }

            if (!line.isEmpty()) {
                base64.append(line);
            }
        }

        if (inBlock) {
            throw new GmSSLException("Missing PEM end boundary");
        }
        if (!done) {
            throw new GmSSLException("Missing PEM block");
        }

        return new Pem(type, Base64Util.decode(base64.toString()));
    }

    public static byte[] decode(String expectedType, String pem) {
        String label = requireType(expectedType);
        Pem block = decode(pem);
        if (!label.equals(block.type())) {
            throw new GmSSLException("Unexpected PEM type");
        }
        return block.content();
    }

    private static int encodedSize(String type, int contentLen) {
        return BEGIN_PREFIX.length()
                + type.length()
                + BOUNDARY_SUFFIX.length()
                + 1
                + Base64Util.encodedSizeWithLineBreaks(contentLen)
                + END_PREFIX.length()
                + type.length()
                + BOUNDARY_SUFFIX.length()
                + 1;
    }

    private static boolean isBoundary(String line, String prefix) {
        return line.startsWith(prefix) && line.endsWith(BOUNDARY_SUFFIX);
    }

    private static String boundaryType(String line, String prefix) {
        String type = line.substring(prefix.length(), line.length() - BOUNDARY_SUFFIX.length());
        return requireType(type);
    }

    private static String requireType(String type) {
        if (type == null || type.isEmpty()) {
            throw new GmSSLException("Invalid PEM type");
        }
        if (!type.equals(type.trim())) {
            throw new GmSSLException("Invalid PEM type");
        }

        boolean hasNonSpace = false;
        for (int i = 0; i < type.length(); i++) {
            char c = type.charAt(i);
            if (c != ' ') {
                hasNonSpace = true;
            }
            if (!isTypeChar(c)) {
                throw new GmSSLException("Invalid PEM type");
            }
        }
        if (!hasNonSpace) {
            throw new GmSSLException("Invalid PEM type");
        }
        return type;
    }

    private static boolean isTypeChar(char c) {
        return ('A' <= c && c <= 'Z')
                || ('a' <= c && c <= 'z')
                || ('0' <= c && c <= '9')
                || c == ' '
                || c == '-';
    }
}
