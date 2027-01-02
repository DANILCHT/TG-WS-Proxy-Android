package com.flowseal.tgwsproxy.core

import com.flowseal.tgwsproxy.net.DataStream
import java.io.ByteArrayOutputStream
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Re-encryption context. Port of bridge.py::CryptoCtx.
 *
 *  - cltDec: decrypt bytes coming from the Telegram client
 *  - cltEnc: encrypt bytes going to the Telegram client
 *  - tgEnc:  encrypt bytes going to Telegram
 *  - tgDec:  decrypt bytes coming from Telegram
 */
class CryptoCtx(
    val cltDec: Crypto.CtrStream,
    val cltEnc: Crypto.CtrStream,
    val tgEnc: Crypto.CtrStream,
    val tgDec: Crypto.CtrStream,
)

/**
 * Splits a TCP stream into individual MTProto transport packets so each one can
 * be sent as its own WebSocket frame. Port of bridge.py::MsgSplitter.
 *
 * The stream is decrypted only to read the packet lengths; what comes out is
 * the ciphertext.
 */
class MsgSplitter(relayInit: ByteArray, private val proto: Int) {

    private companion object {
        /**
         * Telegram's own limits are 1 MB per message and 512 KB per file part.
         * A bigger length means this is not the framing it claims to be.
         */
        const val MAX_PACKET = 4 * 1024 * 1024
    }

    private val dec: Crypto.CtrStream = Crypto.CtrStream(
        relayInit.copyOfRange(8, 40),
        relayInit.copyOfRange(40, 56),
    ).also { it.skip(64) }

    /** Ciphertext of the packet that is not complete yet. */
    private val started = ByteArrayOutputStream()

    /** Plaintext header of that packet. */
    private val header = ByteArray(4)
    private var headerLen = 0

    /** Payload bytes it still needs; only meaningful once the header is complete. */
    private var payloadLeft = 0

    private var disabled = false

    fun split(chunk: ByteArray): List<ByteArray> = split(chunk, 0, chunk.size)

    fun split(chunk: ByteArray, off: Int, len: Int): List<ByteArray> {
        if (len == 0) return emptyList()
        if (disabled) return listOf(chunk.copyOfRange(off, off + len))

        val plain = dec.update(chunk, off, len)
        val parts = ArrayList<ByteArray>(4)
        var start = 0 // first byte of the chunk that is in no part yet
        var p = 0
        while (p < len) {
            if (payloadLeft == 0) {
                header[headerLen++] = plain[p++]
                val size = payloadLen() ?: continue
                if (size !in 1..MAX_PACKET) {
                    disabled = true
                    parts.add(finish(chunk, off + start, len - start))
                    return parts
                }
                payloadLeft = size
            } else {
                val n = minOf(payloadLeft, len - p)
                payloadLeft -= n
                p += n
                if (payloadLeft == 0) {
                    parts.add(finish(chunk, off + start, p - start))
                    start = p
                    headerLen = 0
                }
            }
        }
        if (start < len) started.write(chunk, off + start, len - start)
        return parts
    }

    /** The incomplete packet, for when the client hangs up in the middle of it. */
    fun flush(): List<ByteArray> =
        if (started.size() == 0) emptyList() else listOf(started.toByteArray()).also { started.reset() }

    /** What was collected so far plus the given bytes. */
    private fun finish(chunk: ByteArray, off: Int, len: Int): ByteArray {
        if (started.size() == 0) return chunk.copyOfRange(off, off + len)
        started.write(chunk, off, len)
        return started.toByteArray().also { started.reset() }
    }

    /** Payload length from the header read so far; null = it is not complete, 0 = give up. */
    private fun payloadLen(): Int? = when (proto) {
        Const.PROTO_ABRIDGED_INT -> {
            // The top bit asks for a quick ack and is not part of the length.
            val first = header[0].toInt() and 0x7F
            when {
                first != 0x7F -> first * 4
                headerLen < 4 -> null
                else -> (byteAt(1) or (byteAt(2) shl 8) or (byteAt(3) shl 16)) * 4
            }
        }

        Const.PROTO_INTERMEDIATE_INT, Const.PROTO_PADDED_INTERMEDIATE_INT ->
            if (headerLen < 4) null
            else byteAt(0) or (byteAt(1) shl 8) or (byteAt(2) shl 16) or ((byteAt(3) and 0x7F) shl 24)

        else -> 0
    }

    private fun byteAt(i: Int): Int = header[i].toInt() and 0xFF
}

/**
 * Bidirectional relay with re-encryption between the local client socket and an
 * upstream [Link]. Port of bridge.py::bridge_ws_reencrypt /
 * _bridge_tcp_reencrypt.
 *
 * The downstream direction runs on a helper thread, the upstream direction on
 * the calling thread; the call returns once either side finishes.
 */
object Bridge {

    private const val CHUNK = 65536

    /** How a session ended. */
    enum class End(val text: String) {
        CLIENT("client"),
        UPSTREAM("upstream"),

        /** The watchdog found no life on the Telegram side. */
        DEAD("dead"),

        /** Closed by the proxy itself: it was stopped or the network changed. */
        CLOSED("closed"),
    }

    /** Outcome of one relayed session, used to spot routes that connect but carry nothing. */
    class Session(
        val upBytes: Long,
        val downBytes: Long,
        val durationMs: Long,
        val end: End,
        val reason: String,
        /** Silence before the end with data waiting for an answer, ms; 0 = everything was answered. */
        val unansweredMs: Long = 0,
    )

    private class Cause(val end: End, val reason: String)

    /**
     * [splitter] cuts the client's stream into messages (one WebSocket frame
     * each); without it the bytes go out as they come. [onFirstAnswer] is called
     * once, when Telegram's first bytes arrive.
     */
    fun run(
        client: DataStream,
        link: Link,
        label: String,
        ctx: CryptoCtx,
        splitter: MsgSplitter?,
        watch: Sessions.Session,
        onFirstAnswer: () -> Unit = {},
    ): Session {
        val upBytes = AtomicLong()
        val downBytes = AtomicLong()
        val cause = AtomicReference<Cause?>(null)
        val startTime = System.nanoTime()

        // The first one counts: closing one side makes the other one fail too.
        fun ended(end: End, reason: String) {
            val v = watch.verdict
            val why = if (v == null) Cause(end, reason) else Cause(if (v.dead) End.DEAD else End.CLOSED, v.reason)
            cause.compareAndSet(null, why)
        }

        val downThread = Thread({
            try {
                while (true) {
                    val data = try {
                        link.receive()
                    } catch (e: Exception) {
                        ended(End.UPSTREAM, describe(e))
                        break
                    }
                    if (data == null) {
                        ended(End.UPSTREAM, "closed")
                        break
                    }
                    watch.received()
                    if (data.isEmpty()) continue
                    Stats.bytesDown.addAndGet(data.size.toLong())
                    if (downBytes.getAndAdd(data.size.toLong()) == 0L) onFirstAnswer()
                    val out = ctx.cltEnc.update(ctx.tgDec.update(data))
                    try {
                        client.write(out)
                        client.flush()
                    } catch (e: Exception) {
                        ended(End.CLIENT, describe(e))
                        break
                    }
                }
            } finally {
                runCatching { client.close() }
            }
        }, "session-down")
        downThread.isDaemon = true
        downThread.start()

        val buf = ByteArray(CHUNK)
        val unanswered: Long
        try {
            while (true) {
                val n = try {
                    client.read(buf, 0, CHUNK)
                } catch (e: Exception) {
                    ended(End.CLIENT, describe(e))
                    break
                }
                if (n < 0) {
                    ended(End.CLIENT, "closed")
                    splitter?.flush()?.let { if (it.isNotEmpty()) runCatching { link.send(it) } }
                    break
                }
                Stats.bytesUp.addAndGet(n.toLong())
                upBytes.addAndGet(n.toLong())
                val enc = ctx.tgEnc.update(ctx.cltDec.update(buf, 0, n))
                val parts = splitter?.split(enc) ?: listOf(enc)
                if (parts.isEmpty()) continue
                watch.sending(n)
                try {
                    link.send(parts)
                } catch (e: Exception) {
                    ended(End.UPSTREAM, describe(e))
                    break
                }
            }
        } finally {
            unanswered = watch.unansweredMs()
            runCatching { link.close() }
            runCatching { client.close() }
            runCatching { downThread.join(2_000) }
        }

        val why = cause.get() ?: Cause(End.CLIENT, "closed")
        val session = Session(
            upBytes.get(), downBytes.get(),
            (System.nanoTime() - startTime) / 1_000_000,
            why.end, why.reason, unanswered,
        )
        Logger.i(
            "[$label] session closed (${session.end.text}: ${session.reason}): " +
                "^${Const.humanBytes(session.upBytes)} v${Const.humanBytes(session.downBytes)} " +
                String.format(java.util.Locale.US, "in %.1fs", session.durationMs / 1000.0) +
                if (unanswered > 1_000) ", silent for the last ${unanswered / 1000}s" else ""
        )
        return session
    }

    private fun describe(e: Exception): String = when (e) {
        is java.net.SocketTimeoutException -> "timed out"
        is java.io.EOFException -> "connection dropped"
        else -> e.message?.take(80) ?: e.javaClass.simpleName
    }
}
