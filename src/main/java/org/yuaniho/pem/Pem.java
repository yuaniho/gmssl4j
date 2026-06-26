package org.yuaniho.pem;

import org.yuaniho.core.GmSSLException;

public record Pem(
        String type,
        byte[] content
) {
    public Pem {
        if (type == null || content == null) {
            throw new GmSSLException("Invalid PEM block");
        }
        content = content.clone();
    }

    @Override
    public byte[] content() {
        return content.clone();
    }
}
