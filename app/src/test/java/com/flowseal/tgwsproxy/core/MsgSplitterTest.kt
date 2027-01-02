package com.flowseal.tgwsproxy.core

import com.flowseal.tgwsproxy.core.Crypto.CtrStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Kotlin port of tests/test_bridge.py. */
class MsgSplitterTest {

    private fun relayInit(): ByteArray = Crypto.randomBytes(64)

    private fun encryptor(relayInit: ByteArray): CtrStream =
        CtrStream(relayInit.copyOfRange(8, 40), relayInit.copyOfRange(40, 56))
            .also { it.skip(64) }

    private fun abridged(payload: ByteArray): ByteArray {
        val words = payload.size / 4
        return if (words < 0x7F) {
            byteArrayOf(words.toByte()) + payload
        } else {
            byteArrayOf(0x7F) + byteArrayOf(
                (words and 0xFF).toByte(),
                ((words shr 8) and 0xFF).toByte(),
                ((words shr 16) and 0xFF).toByte(),
            ) + payload
        }
    }

    private fun intermediate(payload: ByteArray): ByteArray {
        val n = payload.size
        return byteArrayOf(
            (n and 0xFF).toByte(),
            ((n shr 8) and 0xFF).toByte(),
            ((n shr 16) and 0xFF).toByte(),
            ((n shr 24) and 0xFF).toByte(),
        ) + payload
    }

    private class Split(
        val splitter: MsgSplitter,
        val stream: ByteArray,
        val parts: List<ByteArray>,
    )

    private fun split(
        protoInt: Int,
        packets: List<ByteArray>,
        chunkSizes: List<Int>? = null,
    ): Split {
        val init = relayInit()
        val splitter = MsgSplitter(init, protoInt)
        val enc = encryptor(init)
        var plain = ByteArray(0)
        for (p in packets) plain += p
        val stream = enc.update(plain)

        val chunks = ArrayList<ByteArray>()
        if (chunkSizes == null) {
            chunks.add(stream)
        } else {
            var offset = 0
            for (size in chunkSizes) {
                val end = minOf(offset + size, stream.size)
                chunks.add(stream.copyOfRange(offset, end))
                offset = end
            }
            if (offset < stream.size) chunks.add(stream.copyOfRange(offset, stream.size))
        }

        val parts = ArrayList<ByteArray>()
        for (c in chunks) parts.addAll(splitter.split(c))
        return Split(splitter, stream, parts)
    }

    private fun join(parts: List<ByteArray>): ByteArray {
        var out = ByteArray(0)
        for (p in parts) out += p
        return out
    }

    @Test
    fun abridgedStreamSplitsIntoPackets() {
        val packets = listOf(
            abridged(ByteArray(4) { 'a'.code.toByte() }),
            abridged(ByteArray(16) { 'b'.code.toByte() }),
            abridged(ByteArray(40) { 'c'.code.toByte() }),
        )
        val r = split(Const.PROTO_ABRIDGED_INT, packets)
        assertEquals(3, r.parts.size)
        assertTrue(join(r.parts).contentEquals(r.stream))
        assertEquals(listOf(5, 17, 41), r.parts.map { it.size })
    }

    @Test
    fun intermediateStreamSplitsIntoPackets() {
        val packets = listOf(
            intermediate(ByteArray(8) { 'a'.code.toByte() }),
            intermediate(ByteArray(12) { 'b'.code.toByte() }),
        )
        val r = split(Const.PROTO_INTERMEDIATE_INT, packets)
        assertEquals(2, r.parts.size)
        assertTrue(join(r.parts).contentEquals(r.stream))
    }

    @Test
    fun paddedIntermediateUsesIntermediateFraming() {
        val packets = listOf(intermediate(ByteArray(20) { 'z'.code.toByte() }))
        val r = split(Const.PROTO_PADDED_INTERMEDIATE_INT, packets)
        assertEquals(1, r.parts.size)
        assertTrue(r.parts[0].contentEquals(r.stream))
    }

    @Test
    fun partialPacketIsBufferedUntilComplete() {
        val packet = abridged(ByteArray(20) { 'a'.code.toByte() })
        val r = split(
            Const.PROTO_ABRIDGED_INT, listOf(packet),
            chunkSizes = List(packet.size - 1) { 1 },
        )
        assertEquals(1, r.parts.size)
        assertTrue(r.parts[0].contentEquals(r.stream))
    }

    @Test
    fun splitPreservesStreamAcrossArbitraryChunking() {
        val packets = (0 until 8).map { i ->
            intermediate(ByteArray(16) { i.toByte() })
        }
        val r = split(Const.PROTO_INTERMEDIATE_INT, packets, chunkSizes = listOf(7, 3, 50, 11))
        assertTrue(join(r.parts).contentEquals(r.stream))
        assertEquals(8, r.parts.size)
    }

    @Test
    fun emptyChunkYieldsNothing() {
        val splitter = MsgSplitter(relayInit(), Const.PROTO_INTERMEDIATE_INT)
        assertTrue(splitter.split(ByteArray(0)).isEmpty())
    }

    @Test
    fun zeroLengthPacketDisablesSplitting() {
        val init = relayInit()
        val splitter = MsgSplitter(init, Const.PROTO_INTERMEDIATE_INT)
        val enc = encryptor(init)
        val stream = enc.update(byteArrayOf(0, 0, 0, 0) + "tail".toByteArray())
        val parts = splitter.split(stream)
        assertEquals(1, parts.size)
        assertTrue(parts[0].contentEquals(stream))

        val raw = "raw".toByteArray()
        val after = splitter.split(raw)
        assertEquals(1, after.size)
        assertTrue(after[0].contentEquals(raw))
    }

    @Test
    fun flushReturnsBufferedTailOnce() {
        val init = relayInit()
        val splitter = MsgSplitter(init, Const.PROTO_INTERMEDIATE_INT)
        val enc = encryptor(init)
        val full = intermediate(ByteArray(32) { 'x'.code.toByte() })
        val partial = enc.update(full, 0, 10)
        assertTrue(splitter.split(partial).isEmpty())
        val flushed = splitter.flush()
        assertEquals(1, flushed.size)
        assertTrue(flushed[0].contentEquals(partial))
        assertTrue(splitter.flush().isEmpty())
    }

    /** Random packets of every size class in random chunks: one part per packet, nothing lost. */
    @Test
    fun everyPacketIsOnePartWhateverTheChunks() {
        val rnd = java.util.Random(20261231)
        val protos = listOf(
            Const.PROTO_ABRIDGED_INT, Const.PROTO_INTERMEDIATE_INT, Const.PROTO_PADDED_INTERMEDIATE_INT,
        )
        repeat(60) { round ->
            val proto = protos[round % protos.size]
            val packets = List(1 + rnd.nextInt(12)) {
                val words = when (rnd.nextInt(4)) {
                    0 -> 1 + rnd.nextInt(3)
                    1 -> 0x7D + rnd.nextInt(4) // around the limit of the short header
                    2 -> 1 + rnd.nextInt(2_000)
                    else -> 1 + rnd.nextInt(40)
                }
                val payload = ByteArray(words * 4).also { rnd.nextBytes(it) }
                val packet = if (proto == Const.PROTO_ABRIDGED_INT) abridged(payload) else intermediate(payload)
                // Every now and then the client asks for a quick ack with the top bit.
                if (rnd.nextInt(3) == 0) {
                    val at = if (proto == Const.PROTO_ABRIDGED_INT) 0 else 3
                    packet[at] = (packet[at].toInt() or 0x80).toByte()
                }
                packet
            }
            val total = packets.sumOf { it.size }
            val sizes = ArrayList<Int>()
            var left = total
            while (left > 0) {
                val n = minOf(left, 1 + rnd.nextInt(if (rnd.nextBoolean()) 7 else 5_000))
                sizes.add(n)
                left -= n
            }
            val r = split(proto, packets, chunkSizes = sizes)
            assertEquals("round $round", packets.map { it.size }, r.parts.map { it.size })
            assertTrue("round $round", join(r.parts).contentEquals(r.stream))
            assertTrue(r.splitter.flush().isEmpty())
        }
    }

    @Test
    fun anImpossibleLengthPassesEverythingThrough() {
        val init = relayInit()
        val splitter = MsgSplitter(init, Const.PROTO_INTERMEDIATE_INT)
        // 1 GB: not MTProto. Holding the data back until it is complete would freeze the connection.
        val stream = encryptor(init).update(byteArrayOf(0, 0, 0, 0x40) + ByteArray(50))
        val parts = splitter.split(stream, 0, 2) + splitter.split(stream, 2, 30) + splitter.split(stream, 32, 22)
        assertTrue(join(parts).contentEquals(stream))
        assertTrue(splitter.flush().isEmpty())
    }
}
