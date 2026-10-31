package jp.nya3.fudokey.webauthn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** The test vectors of RFC 8949 Appendix A, for the types that [Cbor] encodes. */
class CborTest {
    private fun hex(value: CborValue): String = Cbor.encode(value).joinToString("") { "%02x".format(it) }

    private fun int(n: Long) = CborValue.Integer(n)

    @Test
    fun encodesUnsignedIntegers() {
        assertEquals("00", hex(int(0)))
        assertEquals("01", hex(int(1)))
        assertEquals("0a", hex(int(10)))
        assertEquals("17", hex(int(23)))
        assertEquals("1818", hex(int(24)))
        assertEquals("1819", hex(int(25)))
        assertEquals("1864", hex(int(100)))
        assertEquals("1903e8", hex(int(1000)))
        assertEquals("1a000f4240", hex(int(1000000)))
        assertEquals("1b000000e8d4a51000", hex(int(1000000000000)))
    }

    @Test
    fun encodesNegativeIntegers() {
        assertEquals("20", hex(int(-1)))
        assertEquals("29", hex(int(-10)))
        assertEquals("3863", hex(int(-100)))
        assertEquals("3903e7", hex(int(-1000)))
        assertEquals("3b7fffffffffffffff", hex(int(Long.MIN_VALUE)))
    }

    @Test
    fun encodesByteStrings() {
        assertEquals("40", hex(CborValue.ByteString(byteArrayOf())))
        assertEquals("4401020304", hex(CborValue.ByteString(byteArrayOf(1, 2, 3, 4))))
    }

    @Test
    fun encodesTextStrings() {
        assertEquals("60", hex(CborValue.TextString("")))
        assertEquals("6161", hex(CborValue.TextString("a")))
        assertEquals("6449455446", hex(CborValue.TextString("IETF")))
        assertEquals("62225c", hex(CborValue.TextString("\"\\")))
        assertEquals("62c3bc", hex(CborValue.TextString("ü")))
        assertEquals("63e6b0b4", hex(CborValue.TextString("水")))
    }

    @Test
    fun encodesMaps() {
        assertEquals("a0", hex(CborValue.Map(emptyList())))
        assertEquals("a201020304", hex(CborValue.Map(listOf(int(1) to int(2), int(3) to int(4)))))
    }

    @Test
    fun sortsMapKeysCanonically() {
        val map = CborValue.Map(
            listOf(
                int(-3) to int(0),
                CborValue.TextString("aa") to int(0),
                int(-1) to int(0),
                int(24) to int(0),
                CborValue.TextString("b") to int(0),
                int(1) to int(0),
            ),
        )
        // 1 (01), -1 (20), -3 (22), 24 (1818), "b" (6162), "aa" (626161).
        assertEquals("a6" + "0100" + "2000" + "2200" + "181800" + "616200" + "62616100", hex(map))
    }

    @Test
    fun rejectsDuplicateMapKeys() {
        assertThrows(IllegalStateException::class.java) {
            Cbor.encode(CborValue.Map(listOf(int(1) to int(2), int(1) to int(3))))
        }
    }
}
