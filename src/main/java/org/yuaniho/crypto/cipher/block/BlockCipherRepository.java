package org.yuaniho.crypto.cipher.block;

import org.yuaniho.core.GmSSLException;

import java.util.HashMap;
import java.util.Map;
import java.util.function.Supplier;

/**
 * block cipher algorithm repository class
 */
public final class BlockCipherRepository {
    private final Map<BlockCipherMeta, Supplier<BlockCipher>> repository = new HashMap<>();
    private final Map<String, BlockCipherMeta> algorithmTable = new HashMap<>();

    /**
     * register a block cipher algorithm implementation
     *
     * @param meta the block cipher metadata
     * @param supplier the block cipher object supplier
     * @throws GmSSLException if metadata or supplier is invalid
     */
    public void register(BlockCipherMeta meta, Supplier<BlockCipher> supplier) {
        if (meta == null || supplier == null) {
            throw new GmSSLException("Cannot register block cipher: metadata and supplier must both be non-null");
        }
        if (meta.algorithm() == null || meta.algorithm().isEmpty()) {
            throw new GmSSLException("Cannot register block cipher: metadata must include a non-empty algorithm name");
        }

        repository.put(meta, supplier);
        algorithmTable.put(meta.algorithm(), meta);
    }

    /**
     * get block cipher metadata by algorithm name
     *
     * @param algorithm the block cipher algorithm name
     * @return the block cipher metadata
     * @throws GmSSLException if the algorithm name is invalid or unsupported
     */
    public BlockCipherMeta getMetaByAlgorithm(String algorithm) {
        if (algorithm == null || algorithm.isEmpty()) {
            throw new GmSSLException("Invalid block cipher algorithm: algorithm name must be non-null and non-empty");
        }

        BlockCipherMeta meta = algorithmTable.get(algorithm);
        if (meta == null) {
            throw new GmSSLException("Unknown block cipher algorithm: " + algorithm + ".\n"
                    + "No metadata has been registered for this name.\n"
                    + "The block package only registers its built-in algorithms automatically;\n"
                    + "external algorithm packages must be initialized or registered before lookup by name.\n"
                    + "Use the algorithm package entry point, its public metadata constant,\n"
                    + "or BlockCiphers.register(...) before calling getCipher(String).");
        }
        return meta;
    }

    /**
     * get a new block cipher object by metadata
     *
     * @param meta the block cipher metadata
     * @return a new block cipher object
     * @throws GmSSLException if the metadata is invalid or unsupported
     */
    public BlockCipher getCipher(BlockCipherMeta meta) {
        if (meta == null) {
            throw new GmSSLException("Invalid block cipher metadata: metadata must be non-null");
        }

        Supplier<BlockCipher> supplier = repository.get(meta);
        if (supplier == null) {
            throw new GmSSLException("Unsupported block cipher algorithm: " + meta.algorithm() + ". "
                    + "Metadata was provided, but no cipher implementation supplier has been registered. "
                    + "Register the implementation with BlockCiphers.register(meta, supplier), "
                    + "or ensure the algorithm package has been initialized before using this metadata.");
        }

        return supplier.get();
    }

    /**
     * get a new block cipher object by algorithm name
     *
     * @param algorithm the block cipher algorithm name
     * @return a new block cipher object
     */
    public BlockCipher getCipher(String algorithm) {
        return getCipher(getMetaByAlgorithm(algorithm));
    }
}
