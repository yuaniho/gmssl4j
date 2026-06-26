package org.yuaniho.sm2.expand.commit;

import org.yuaniho.core.Bytes;
import org.yuaniho.core.GmSSLException;
import org.yuaniho.crypto.ec.EcPointUtil;
import org.yuaniho.crypto.math.Uint256;

public final class Sm2Commitment {
    public static final int COMMITMENT_SIZE = EcPointUtil.COMPRESSED_SIZE;
    public static final int RANDOM_SIZE = Uint256.BYTE_SIZE;

    private final byte[] commitment;
    private final Uint256 random;

    public Sm2Commitment(byte[] commitment, Uint256 random) {
        if (commitment == null || commitment.length != COMMITMENT_SIZE
                || (commitment[0] != 0x02 && commitment[0] != 0x03)
                || random == null || random.isZero()) {
            throw new GmSSLException("Invalid SM2 commitment");
        }
        this.commitment = Bytes.copy(commitment);
        this.random = random.copy().clearOverflow();
    }

    public static Sm2Commitment of(byte[] commitment, byte[] random) {
        if (random == null || random.length != RANDOM_SIZE) {
            throw new GmSSLException("Invalid SM2 commitment random");
        }
        return new Sm2Commitment(commitment, Uint256.fromBytes(random));
    }

    public byte[] commitment() {
        return Bytes.copy(commitment);
    }

    public byte[] commitmentRef() {
        return commitment;
    }

    public Uint256 random() {
        return random.copy().clearOverflow();
    }

    public Uint256 randomRef() {
        return random;
    }

    public byte[] randomBytes() {
        return random.toBytes();
    }
}
