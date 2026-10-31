package jp.nya3.fudokey.webauthn

import java.io.ByteArrayOutputStream

/** The CBOR data items that the authenticator encodes: only those that WebAuthn responses need. */
sealed interface CborValue {
    /** An unsigned (major type 0) or negative (major type 1) integer. */
    data class Integer(val value: Long) : CborValue

    class ByteString(val bytes: ByteArray) : CborValue

    data class TextString(val text: String) : CborValue

    /** A map, encoded with its keys in the canonical order whatever the order of [entries]. */
    class Map(val entries: List<Pair<CborValue, CborValue>>) : CborValue
}

/**
 * A minimal CBOR encoder (RFC 8949). It encodes only, with the shortest form of each argument and
 * the map keys sorted in the CTAP2 canonical order: shorter encoded keys first, then bytewise.
 */
object Cbor {
    fun encode(value: CborValue): ByteArray = ByteArrayOutputStream().also { write(it, value) }.toByteArray()

    private fun write(out: ByteArrayOutputStream, value: CborValue) {
        when (value) {
            is CborValue.Integer ->
                if (value.value >= 0) {
                    writeHead(out, MAJOR_UNSIGNED, value.value)
                } else {
                    // -1 - n, which does not overflow for any negative Long.
                    writeHead(out, MAJOR_NEGATIVE, -1 - value.value)
                }
            is CborValue.ByteString -> {
                writeHead(out, MAJOR_BYTES, value.bytes.size.toLong())
                out.write(value.bytes)
            }
            is CborValue.TextString -> {
                val utf8 = value.text.toByteArray(Charsets.UTF_8)
                writeHead(out, MAJOR_TEXT, utf8.size.toLong())
                out.write(utf8)
            }
            is CborValue.Map -> {
                val entries = value.entries.map { (key, item) -> encode(key) to item }
                    .sortedWith { a, b -> compareCanonically(a.first, b.first) }
                for (i in 1 until entries.size) {
                    check(!entries[i - 1].first.contentEquals(entries[i].first)) { "Duplicate CBOR map key" }
                }
                writeHead(out, MAJOR_MAP, entries.size.toLong())
                for ((key, item) in entries) {
                    out.write(key)
                    write(out, item)
                }
            }
        }
    }

    /** Writes the initial byte and the argument [n] (non-negative) in its shortest form. */
    private fun writeHead(out: ByteArrayOutputStream, major: Int, n: Long) {
        require(n >= 0)
        val type = major shl 5
        when {
            n < 24 -> out.write(type or n.toInt())
            n <= 0xff -> {
                out.write(type or 24)
                writeBigEndian(out, n, 1)
            }
            n <= 0xffff -> {
                out.write(type or 25)
                writeBigEndian(out, n, 2)
            }
            n <= 0xffff_ffffL -> {
                out.write(type or 26)
                writeBigEndian(out, n, 4)
            }
            else -> {
                out.write(type or 27)
                writeBigEndian(out, n, 8)
            }
        }
    }

    private fun writeBigEndian(out: ByteArrayOutputStream, n: Long, size: Int) {
        for (i in size - 1 downTo 0) out.write((n ushr (8 * i)).toInt() and 0xff)
    }

    private fun compareCanonically(a: ByteArray, b: ByteArray): Int {
        if (a.size != b.size) return a.size.compareTo(b.size)
        for (i in a.indices) {
            val c = (a[i].toInt() and 0xff).compareTo(b[i].toInt() and 0xff)
            if (c != 0) return c
        }
        return 0
    }

    private const val MAJOR_UNSIGNED = 0
    private const val MAJOR_NEGATIVE = 1
    private const val MAJOR_BYTES = 2
    private const val MAJOR_TEXT = 3
    private const val MAJOR_MAP = 5
}
