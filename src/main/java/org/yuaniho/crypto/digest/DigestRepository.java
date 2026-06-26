package org.yuaniho.crypto.digest;

import org.yuaniho.core.GmSSLException;
import org.yuaniho.core.ObjectIdentifier;

import java.util.HashMap;
import java.util.Map;
import java.util.function.Supplier;

/**
 * digest algorithm repository class
 */
final class DigestRepository {
    private final Map<DigestMeta, Supplier<Digest>> repository = new HashMap<>();
    private final Map<String, DigestMeta> algorithmTable = new HashMap<>();
    private final Map<ObjectIdentifier, DigestMeta> OIDTable = new HashMap<>();

    /**
     * register a digest algorithm implementation
     *
     * @param meta the digest metadata
     * @param supplier the digest object supplier
     * @throws GmSSLException if metadata or supplier is invalid
     */
    public void register(DigestMeta meta, Supplier<Digest> supplier) {
        if(meta == null || supplier == null) {
            throw new GmSSLException("Cannot register digest: metadata and supplier must both be non-null");
        }
        if(meta.oid() == null || meta.algorithm() == null) {
            throw new GmSSLException("Cannot register digest: metadata must include a non-null algorithm name and OID");
        }
        repository.put(meta, supplier);
        algorithmTable.put(meta.algorithm(), meta);
        OIDTable.put(meta.oid(), meta);
    }

    /**
     * get digest metadata by algorithm name
     *
     * @param algorithm the digest algorithm name
     * @return the digest metadata
     * @throws GmSSLException if the algorithm name is invalid or unsupported
     */
    public DigestMeta getMetaByAlgorithm(String algorithm) {
        if (algorithm == null || algorithm.isEmpty()) {
            throw new GmSSLException("Invalid digest algorithm: algorithm name must be non-null and non-empty");
        }

        DigestMeta meta = algorithmTable.get(algorithm);
        if (meta == null) {
            throw new GmSSLException("Unknown digest algorithm: " + algorithm + ".\n"
                    + "No metadata has been registered for this name.\n"
                    + "The digest package only registers its built-in algorithms automatically;\n"
                    + "external digest packages must be initialized or registered before lookup by name.\n"
                    + "Use the algorithm package entry point, its public metadata constant,\n"
                    + "or Digests.register(...) before calling getDigester(String).");
        }
        return meta;
    }

    /**
     * get digest metadata by object identifier
     *
     * @param oid the digest algorithm object identifier
     * @return the digest metadata
     * @throws GmSSLException if the object identifier is invalid or unsupported
     */
    public DigestMeta getMetaByOid(ObjectIdentifier oid) {
        if (oid == null) {
            throw new GmSSLException("Invalid digest OID: OID must be non-null");
        }

        DigestMeta meta = OIDTable.get(oid);
        if (meta == null) {
            throw new GmSSLException("Unknown digest OID: " + oid + ".\n"
                    + "No metadata has been registered for this OID.\n"
                    + "The digest package only registers its built-in algorithms automatically;\n"
                    + "external digest packages must be initialized or registered before lookup by OID.\n"
                    + "Use the algorithm package entry point, its public metadata constant,\n"
                    + "or Digests.register(...) before calling getDigester(DigestMeta).");
        }
        return meta;
    }

    /**
     * get a new digest object by metadata
     *
     * @param meta the digest metadata
     * @return a new digest object
     * @throws GmSSLException if the metadata is null or unsupported
     */
    public Digest getDigester(DigestMeta meta) {
        if (meta == null) {
            throw new GmSSLException("Invalid digest metadata: metadata must be non-null");
        }

        Supplier<Digest> digest = repository.get(meta);
        if (digest == null) {
            throw new GmSSLException("Unsupported digest algorithm: " + meta.algorithm() + ".\n"
                    + "Metadata was provided, but no digest implementation supplier has been registered.\n"
                    + "Register the implementation with Digests.register(meta, supplier),\n"
                    + "or ensure the algorithm package has been initialized before using this metadata.");
        }

        return digest.get();
    }

    /**
     * get a new digest object by algorithm name
     *
     * @param algorithm the digest algorithm name
     * @return a new digest object
     */
    public Digest getDigester(String algorithm) {
        return getDigester(getMetaByAlgorithm(algorithm));
    }

    /**
     * get a new digest object by object identifier
     *
     * @param oid the digest algorithm object identifier
     * @return a new digest object
     */
    public Digest getDigester(ObjectIdentifier oid) {
        return getDigester(getMetaByOid(oid));
    }
}
