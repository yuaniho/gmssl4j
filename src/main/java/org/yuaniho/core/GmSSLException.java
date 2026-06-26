package org.yuaniho.core;

/**
 * GmSSL exception class
 */
public class GmSSLException extends RuntimeException {
    /**
     * throw GmSSL exception with exception message
     * @param message exception message
     */
    public GmSSLException(String message) {
        super(message);
    }

    /**
     * throw GmSSL exception with exception message and cause
     * @param message exception message
     * @param cause exception cause
     */
    public GmSSLException(String message, Throwable cause) {
        super(message, cause);
    }
}
