package org.yuaniho.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * GmSSL file util
 */
public final class FileUtil {
    private FileUtil() {}

    /**
     * get file size
     *
     * @param file the file path
     * @return the file size
     * @throws GmSSLException if the file path is null or the file size cannot be read
     */
    public static long size(String file) {
        if (file == null) {
            throw new GmSSLException("Null file path");
        }
        return size(Path.of(file));
    }

    /**
     * get file size
     *
     * @param file the file path
     * @return the file size
     * @throws GmSSLException if the file path is null or the file size cannot be read
     */
    public static long size(Path file) {
        if (file == null) {
            throw new GmSSLException("Null file path");
        }

        try {
            return Files.size(file);
        } catch (IOException e) {
            throw new GmSSLException("Failed to get file size", e);
        }
    }

    /**
     * read all file data into a byte array
     *
     * @param file the file path
     * @return the file data
     * @throws GmSSLException if the file path is null, the file is too large,
     * or the file data cannot be read
     */
    public static byte[] readAll(String file) {
        if (file == null) {
            throw new GmSSLException("Null file path");
        }
        return readAll(Path.of(file));
    }

    /**
     * read all file data into a byte array
     *
     * @param file the file path
     * @return the file data
     * @throws GmSSLException if the file path is null, the file is too large,
     * or the file data cannot be read
     */
    public static byte[] readAll(Path file) {
        long size = size(file);

        if (size > Integer.MAX_VALUE) {
            throw new GmSSLException("File too large");
        }

        try {
            return Files.readAllBytes(file);
        } catch (IOException e) {
            throw new GmSSLException("Failed to read file", e);
        }
    }
}
