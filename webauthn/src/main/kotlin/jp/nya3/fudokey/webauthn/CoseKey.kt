package jp.nya3.fudokey.webauthn

import java.math.BigInteger
import java.security.interfaces.ECPublicKey

/** COSE_Key encoding of credential public keys (RFC 9052, RFC 9053). */
object CoseKey {
    private const val LABEL_KTY = 1L
    private const val LABEL_ALG = 3L
    private const val LABEL_CRV = -1L
    private const val LABEL_X = -2L
    private const val LABEL_Y = -3L
    private const val KTY_EC2 = 2L

    /**
     * Encodes [key], which must be on the curve of [algorithm], as an EC2 COSE_Key:
     * `{1: 2, 3: alg, -1: crv, -2: x, -3: y}` (design §6.2).
     */
    fun encode(key: ECPublicKey, algorithm: CredentialAlgorithm): ByteArray {
        require(key.params.curve.field.fieldSize == algorithm.curveBits) { "Not a key on the curve of $algorithm" }
        return Cbor.encode(
            CborValue.Map(
                listOf(
                    CborValue.Integer(LABEL_KTY) to CborValue.Integer(KTY_EC2),
                    CborValue.Integer(LABEL_ALG) to CborValue.Integer(algorithm.coseAlgorithm),
                    CborValue.Integer(LABEL_CRV) to CborValue.Integer(algorithm.coseCurve),
                    CborValue.Integer(LABEL_X) to
                        CborValue.ByteString(toCoordinate(key.w.affineX, algorithm.coordinateSize)),
                    CborValue.Integer(LABEL_Y) to
                        CborValue.ByteString(toCoordinate(key.w.affineY, algorithm.coordinateSize)),
                ),
            ),
        )
    }

    /**
     * Returns [n] as an unsigned big-endian integer of exactly [size] bytes: [BigInteger.toByteArray]
     * gives the shortest two's complement form, which may have an extra leading zero byte for the
     * sign, or fewer bytes when the coordinate has leading zeros.
     */
    internal fun toCoordinate(n: BigInteger, size: Int): ByteArray {
        require(n.signum() >= 0 && n.bitLength() <= size * 8) { "Not a coordinate of $size bytes" }
        val bytes = n.toByteArray()
        val out = ByteArray(size)
        val length = minOf(bytes.size, size)
        System.arraycopy(bytes, bytes.size - length, out, size - length, length)
        return out
    }
}
