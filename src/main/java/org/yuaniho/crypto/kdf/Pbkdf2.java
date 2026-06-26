package org.yuaniho.crypto.kdf;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.digest.DigestMeta;
import org.yuaniho.crypto.digest.Digests;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.GeneralSecurityException;

import static org.yuaniho.tag.AlgorithmTag.*;

/**
 * PBKDF2 key derivation function
 */
public final class Pbkdf2 {
    private Pbkdf2() {
    }

    /**
     * derive key material with specified digest metadata
     *
     * @param digestMeta the digest metadata
     * @param password the password
     * @param salt the salt
     * @param iterationCount the iteration count
     * @param keyLength the output key length in bytes
     * @return the derived key material
     * @throws GmSSLException if input parameter or PBKDF2 algorithm is invalid
     */
    public static byte[] derive(DigestMeta digestMeta, char[] password, byte[] salt,
                                int iterationCount, int keyLength) {
        String algorithm = algorithm(digestMeta);
        checkInput(password, salt, iterationCount, keyLength);

        PBEKeySpec spec = new PBEKeySpec(password, salt, iterationCount, keyLength * 8);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(algorithm);
            return factory.generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new GmSSLException("PBKDF2 failed", e);
        } finally {
            spec.clearPassword();
        }
    }

    /**
     * derive key material with specified digest algorithm
     *
     * @param digestAlgorithm the digest algorithm name
     * @param password the password
     * @param salt the salt
     * @param iterationCount the iteration count
     * @param keyLength the output key length in bytes
     * @return the derived key material
     * @throws GmSSLException if input parameter or PBKDF2 algorithm is invalid
     */
    public static byte[] derive(String digestAlgorithm, char[] password, byte[] salt,
                                int iterationCount, int keyLength) {
        return derive(Digests.getDigester(digestAlgorithm).meta(), password, salt, iterationCount, keyLength);
    }

    private static void checkInput(char[] password, byte[] salt, int iterationCount, int keyLength) {
        if (password == null) {
            throw new GmSSLException("Invalid PBKDF2 password");
        }
        if (salt == null || salt.length == 0) {
            throw new GmSSLException("Invalid PBKDF2 salt");
        }
        if (iterationCount <= 0) {
            throw new GmSSLException("Invalid PBKDF2 iteration count");
        }
        if (keyLength <= 0 || keyLength > Integer.MAX_VALUE / 8) {
            throw new GmSSLException("Invalid PBKDF2 key length");
        }
    }

    private static String algorithm(DigestMeta digestMeta) {
        if (digestMeta == null || digestMeta.algorithm() == null) {
            throw new GmSSLException("Invalid PBKDF2 digest metadata");
        }

        return switch (digestMeta.algorithm()) {
            case SHA1 -> "PBKDF2WithHmacSHA1";
            case SHA224 -> "PBKDF2WithHmacSHA224";
            case SHA256 -> "PBKDF2WithHmacSHA256";
            case SHA384 -> "PBKDF2WithHmacSHA384";
            case SHA512 -> "PBKDF2WithHmacSHA512";
            case SHA512_224 -> "PBKDF2WithHmacSHA512/224";
            case SHA512_256 -> "PBKDF2WithHmacSHA512/256";
            default -> throw new GmSSLException("Unsupported PBKDF2 digest algorithm: " + digestMeta.algorithm());
        };
    }
}
