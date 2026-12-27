package jp.nya3.fudokey.webauthn

import java.math.BigInteger
import java.security.PublicKey
import java.security.interfaces.ECPublicKey

/** COSE_Key encoding of credential public keys (RFC 9052, RFC 9053, RFC 9964). */
object CoseKey {
    private const val LABEL_KTY = 1L
    private const val LABEL_ALG = 3L
    private const val LABEL_CRV = -1L
    private const val LABEL_X = -2L
    private const val LABEL_Y = -3L
    private const val LABEL_AKP_PUB = -1L
    private const val KTY_EC2 = 2L
    private const val KTY_AKP = 7L
    private const val CRV_P256 = 1L
    private const val CRV_P384 = 2L

    /*
     * The DER SubjectPublicKeyInfo of ML-DSA keys up to the key itself (RFC 9881): a sequence of the
     * AlgorithmIdentifier, with the OID 2.16.840.1.101.3.4.3.18 or .19 and no parameters, and the
     * header of the bit string.
     */
    private val ML_DSA_65_SPKI_PREFIX = hex("308207b2300b0609608648016503040312038207a100")
    private val ML_DSA_87_SPKI_PREFIX = hex("30820a32300b060960864801650304031303820a2100")

    /** Encodes [key], which must be a key for [algorithm], as a COSE_Key (design §6.2). */
    fun encode(algorithm: SigningAlgorithm, key: PublicKey): ByteArray =
        when (algorithm) {
            SigningAlgorithm.ML_DSA_87 -> encodeAkp(algorithm, rawPublicKey(key.encoded, ML_DSA_87_SPKI_PREFIX, size = 2592))
            SigningAlgorithm.ML_DSA_65 -> encodeAkp(algorithm, rawPublicKey(key.encoded, ML_DSA_65_SPKI_PREFIX, size = 1952))
            SigningAlgorithm.ES384 -> encodeEc2(algorithm, key as ECPublicKey, CRV_P384, coordinateSize = 48)
            SigningAlgorithm.ES256 -> encodeEc2(algorithm, key as ECPublicKey, CRV_P256, coordinateSize = 32)
        }

    /** Returns `{1: 2, 3: alg, -1: crv, -2: x, -3: y}`. */
    private fun encodeEc2(algorithm: SigningAlgorithm, key: ECPublicKey, curve: Long, coordinateSize: Int): ByteArray {
        require(key.params.curve.field.fieldSize == coordinateSize * 8) { "Not a key for $algorithm" }
        return Cbor.encode(
            CborValue.Map(
                listOf(
                    CborValue.Integer(LABEL_KTY) to CborValue.Integer(KTY_EC2),
                    CborValue.Integer(LABEL_ALG) to CborValue.Integer(algorithm.coseId),
                    CborValue.Integer(LABEL_CRV) to CborValue.Integer(curve),
                    CborValue.Integer(LABEL_X) to CborValue.ByteString(toCoordinate(key.w.affineX, coordinateSize)),
                    CborValue.Integer(LABEL_Y) to CborValue.ByteString(toCoordinate(key.w.affineY, coordinateSize)),
                ),
            ),
        )
    }

    /** Returns `{1: 7, 3: alg, -1: pub}`. */
    private fun encodeAkp(algorithm: SigningAlgorithm, publicKey: ByteArray): ByteArray =
        Cbor.encode(
            CborValue.Map(
                listOf(
                    CborValue.Integer(LABEL_KTY) to CborValue.Integer(KTY_AKP),
                    CborValue.Integer(LABEL_ALG) to CborValue.Integer(algorithm.coseId),
                    CborValue.Integer(LABEL_AKP_PUB) to CborValue.ByteString(publicKey),
                ),
            ),
        )

    /**
     * Returns the raw public key of [size] bytes that follows [prefix] in [spki]. DER has a single
     * encoding of a key of a fixed length, so that comparing the prefix checks all of the structure.
     */
    private fun rawPublicKey(spki: ByteArray, prefix: ByteArray, size: Int): ByteArray {
        require(spki.size == prefix.size + size && spki.copyOf(prefix.size).contentEquals(prefix)) {
            "Not a key for the algorithm"
        }
        return spki.copyOfRange(prefix.size, spki.size)
    }

    private fun hex(digits: String): ByteArray = digits.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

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
