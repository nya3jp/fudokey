package jp.nya3.fudokey.webauthn

import java.math.BigInteger
import java.security.interfaces.ECPublicKey

/** COSE_Key encoding of credential public keys (RFC 9052, RFC 9053). */
object CoseKey {
    /** COSE algorithm ES256: ECDSA with SHA-256. */
    const val ALG_ES256 = -7L

    private const val LABEL_KTY = 1L
    private const val LABEL_ALG = 3L
    private const val LABEL_CRV = -1L
    private const val LABEL_X = -2L
    private const val LABEL_Y = -3L
    private const val KTY_EC2 = 2L
    private const val CRV_P256 = 1L
    private const val P256_COORDINATE_SIZE = 32

    /**
     * Encodes [key], which must be on P-256, as an EC2 COSE_Key for ES256:
     * `{1: 2, 3: -7, -1: 1, -2: x, -3: y}` (design §6.2).
     */
    fun encodeEs256(key: ECPublicKey): ByteArray {
        require(key.params.curve.field.fieldSize == 256) { "Not a P-256 key" }
        return Cbor.encode(
            CborValue.Map(
                listOf(
                    CborValue.Integer(LABEL_KTY) to CborValue.Integer(KTY_EC2),
                    CborValue.Integer(LABEL_ALG) to CborValue.Integer(ALG_ES256),
                    CborValue.Integer(LABEL_CRV) to CborValue.Integer(CRV_P256),
                    CborValue.Integer(LABEL_X) to CborValue.ByteString(toCoordinate(key.w.affineX)),
                    CborValue.Integer(LABEL_Y) to CborValue.ByteString(toCoordinate(key.w.affineY)),
                ),
            ),
        )
    }

    /**
     * Returns [n] as an unsigned big-endian integer of exactly 32 bytes: [BigInteger.toByteArray]
     * gives the shortest two's complement form, which may have an extra leading zero byte for the
     * sign, or fewer bytes when the coordinate has leading zeros.
     */
    internal fun toCoordinate(n: BigInteger): ByteArray {
        require(n.signum() >= 0 && n.bitLength() <= P256_COORDINATE_SIZE * 8) { "Not a P-256 coordinate" }
        val bytes = n.toByteArray()
        val out = ByteArray(P256_COORDINATE_SIZE)
        val length = minOf(bytes.size, P256_COORDINATE_SIZE)
        System.arraycopy(bytes, bytes.size - length, out, P256_COORDINATE_SIZE - length, length)
        return out
    }
}
