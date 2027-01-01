package com.flowseal.tgwsproxy.net

import android.net.Network
import com.flowseal.tgwsproxy.core.Crypto
import com.flowseal.tgwsproxy.core.Logger
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock

class WsHandshakeError(
    val statusCode: Int,
    val statusLine: String,
    val headers: Map<String, String> = emptyMap(),
    val location: String? = null,
) : Exception("HTTP $statusCode: $statusLine") {
    val isRedirect: Boolean
        get() = statusCode == 301 || statusCode == 302 || statusCode == 303 ||
            statusCode == 307 || statusCode == 308
}

/**
 * Port of proxy/raw_websocket.py — a minimal RFC 6455 client that only does
 * what the MTProto bridge needs: masked binary frames, ping/pong, close.
 *
 * One thread reads ([recv], [isAlive]); any thread may write, [close] or
 * [abort]. Nothing here waits for a write that is stuck: [ping] skips its turn
 * and [close] drops the connection.
 */
class RawWebSocket private constructor(
    private val stream: SocketStream,
    /** True for wss:// (TLS), false for plain ws://. */
    val secure: Boolean,
) {

    companion object {
        const val OP_CONT = 0x0
        const val OP_TEXT = 0x1
        const val OP_BINARY = 0x2
        const val OP_CLOSE = 0x8
        const val OP_PING = 0x9
        const val OP_PONG = 0xA

        const val MAX_MESSAGE_LEN = 16 * 1024 * 1024

        private const val MAX_HEADER_LINE = 8 * 1024
        private const val MAX_HEADERS = 100

        /** First byte of a CLOSE frame: control frames are never fragmented. */
        private const val CLOSE_FRAME_BYTE = 0x80 or OP_CLOSE

        private val CLOSE_REASONS = mapOf(
            1000 to "normal", 1001 to "going_away", 1002 to "protocol_error",
            1003 to "unsupported_data", 1006 to "abnormal", 1007 to "bad_data",
            1008 to "policy_violation", 1009 to "too_big",
            1010 to "missing_extension", 1011 to "internal_error",
        )

        /**
         * Opens a WebSocket to [host] (an IP or hostname) using [domain] for
         * the HTTP Host header and [sni] (defaults to [domain]) for TLS.
         *
         * [secure] = false is upstream's `--no-secure`: plain ws:// on port 80.
         * [verify] defaults to a full check, or chain-only when fronting.
         * [splitFirstPacket] sends the TLS ClientHello in two TCP segments.
         * Plain ws:// requests always go out whole: a split HTTP request gets
         * the flow frozen by Russian DPI (see [FragmentingSocket]).
         */
        @Throws(Exception::class)
        fun connect(
            host: String,
            domain: String,
            timeoutMs: Int = 10_000,
            path: String = "/apiws",
            sni: String? = null,
            bufferSize: Int = 256 * 1024,
            secure: Boolean = true,
            port: Int = if (secure) 443 else 80,
            verify: Tls.Verify? = null,
            connectTimeoutMs: Int = minOf(timeoutMs, 10_000),
            splitFirstPacket: Boolean = Tls.fragmentByDefault,
        ): RawWebSocket {
            val serverName = sni ?: domain

            val stream = if (secure) {
                Tls.connect(
                    host = host,
                    port = port,
                    sni = serverName,
                    connectTimeoutMs = connectTimeoutMs,
                    readTimeoutMs = timeoutMs,
                    bufferSize = bufferSize,
                    fragmentHandshake = splitFirstPacket,
                    verify = verify ?: if (serverName == domain) Tls.Verify.FULL else Tls.Verify.CHAIN,
                    hostnameToVerify = serverName,
                )
            } else {
                SocketStream(Tls.connectPlain(host, port, connectTimeoutMs, bufferSize))
                    .also { it.setReadTimeout(timeoutMs) }
            }

            try {
                val wsKey = Crypto.base64(Crypto.randomBytes(16))

                val req = buildString {
                    append("GET ").append(path).append(" HTTP/1.1\r\n")
                    append("Host: ").append(domain).append("\r\n")
                    append("Upgrade: websocket\r\n")
                    append("Connection: Upgrade\r\n")
                    append("Sec-WebSocket-Key: ").append(wsKey).append("\r\n")
                    append("Sec-WebSocket-Version: 13\r\n")
                    append("Sec-WebSocket-Protocol: binary\r\n")
                    append("\r\n")
                }
                stream.write(req.toByteArray(Charsets.ISO_8859_1))
                stream.flush()

                val responseLines = ArrayList<String>()
                while (true) {
                    val line = stream.readLine(MAX_HEADER_LINE) ?: break
                    val trimmed = line.trim()
                    if (trimmed.isEmpty()) break
                    responseLines.add(trimmed)
                    if (responseLines.size > MAX_HEADERS) throw IOException("too many headers")
                }

                if (responseLines.isEmpty()) throw WsHandshakeError(0, "empty response")

                val firstLine = responseLines[0]
                val parts = firstLine.split(" ", limit = 3)
                val statusCode = if (parts.size >= 2) parts[1].toIntOrNull() ?: 0 else 0

                if (statusCode == 101) {
                    return RawWebSocket(stream, secure)
                }

                val headers = HashMap<String, String>()
                for (hl in responseLines.drop(1)) {
                    val i = hl.indexOf(':')
                    if (i > 0) {
                        headers[hl.substring(0, i).trim().lowercase()] = hl.substring(i + 1).trim()
                    }
                }
                throw WsHandshakeError(statusCode, firstLine, headers, headers["location"])
            } catch (e: Throwable) {
                stream.abort()
                throw e
            }
        }
    }

    /** No more messages will be sent or received; the TCP connection may still be closing. */
    @Volatile
    var closed: Boolean = false
        private set

    /** The connection itself has been given up. */
    private val released = AtomicBoolean()

    private val writeLock = ReentrantLock()

    /** When the write going on right now began, 0 = none. */
    @Volatile
    private var writingSince = 0L

    /** A PONG the reading thread owes but could not send past a write in progress. */
    @Volatile
    private var owedPong: ByteArray? = null

    /** When the oldest PING still without any reaction was sent, 0 = none. */
    @Volatile
    private var pingedAt = 0L

    private val fragments = ByteArrayOutputStream()

    /** Time of the last frame written, for keepalive pings. */
    @Volatile
    var lastSendNanos: Long = System.nanoTime()
        private set

    /** When bytes last arrived, a complete message or not. */
    val lastReadNanos: Long
        get() = stream.lastReadNanos

    /** True once this server has answered a PING, so its silence after one means something. */
    @Volatile
    var answersPings: Boolean = false
        private set

    /** True while an incoming message has begun and is not complete yet. */
    @Volatile
    var midMessage: Boolean = false
        private set

    val isBroken: Boolean
        get() = closed || !stream.isOpen

    /** The network the connection runs over, null when unknown. */
    val network: Network?
        get() = stream.network

    /** How long the write in progress has been going on, ms; 0 when there is none. */
    fun writingForMs(now: Long = System.nanoTime()): Long = since(writingSince, now)

    /** How long a PING has been waiting for any sign of life, ms; 0 when there is none. */
    fun silentAfterPingMs(now: Long = System.nanoTime()): Long = since(pingedAt, now)

    private fun since(start: Long, now: Long): Long =
        if (start == 0L) 0L else maxOf(1L, (now - start) / 1_000_000)

    /** The current time in a form that is never 0, which stands for "not set". */
    private fun stamp(): Long = System.nanoTime() or 1L

    /**
     * For idle connections: false when the server has closed this one or is
     * about to. Only for the thread that owns it, like [recv].
     */
    fun isAlive(): Boolean = !isBroken && stream.isAlive() && stream.peek() != CLOSE_FRAME_BYTE

    fun setReadTimeout(ms: Int) = stream.setReadTimeout(ms)

    @Throws(Exception::class)
    fun send(data: ByteArray) {
        if (closed) throw IOException("WebSocket closed")
        write(WsFraming.buildFrame(OP_BINARY, data, 0, data.size, mask = true))
    }

    /** Sends each of [parts] as its own message, all in one write. */
    @Throws(Exception::class)
    fun sendBatch(parts: List<ByteArray>) {
        if (closed) throw IOException("WebSocket closed")
        if (parts.isNotEmpty()) write(WsFraming.buildFrames(OP_BINARY, parts))
    }

    private fun write(frames: ByteArray) {
        writeLock.lock()
        try {
            writeLocked(frames)
        } finally {
            writeLock.unlock()
        }
        sendOwedPong()
    }

    private fun writeLocked(frames: ByteArray) {
        if (released.get()) throw IOException("WebSocket closed")
        writingSince = stamp()
        try {
            stream.write(frames)
            stream.flush()
            lastSendNanos = System.nanoTime()
        } finally {
            writingSince = 0L
        }
    }

    /** Whoever holds the lock sends the PONG, so the reading thread never waits for it. */
    private fun sendOwedPong() {
        while (owedPong != null && writeLock.tryLock()) {
            try {
                val payload = owedPong ?: return
                owedPong = null
                runCatching { writeLocked(WsFraming.buildFrame(OP_PONG, payload, 0, payload.size, mask = true)) }
            } finally {
                writeLock.unlock()
            }
        }
    }

    /**
     * Sends an empty PING. Keeps idle sessions alive through Cloudflare (which
     * drops a WebSocket after 100 s of silence) and mobile NATs, and shows
     * whether the other side still answers, see [silentAfterPingMs]. Does
     * nothing while something else is being written.
     */
    @Throws(Exception::class)
    fun ping() {
        if (closed || !writeLock.tryLock()) return
        try {
            writeLocked(WsFraming.buildFrame(OP_PING, ByteArray(0), 0, 0, mask = true))
            if (pingedAt == 0L) pingedAt = stamp()
        } finally {
            writeLock.unlock()
        }
        sendOwedPong()
    }

    /** Returns the next application message, or null when the peer closed. */
    @Throws(Exception::class)
    fun recv(): ByteArray? {
        while (!closed) {
            val f = readFrame()
            pingedAt = 0L
            when (f.opcode) {
                OP_CLOSE -> {
                    val (code, reason) = parseClose(f.payload)
                    Logger.d("WS OP_CLOSE from upstream: code=$code reason='$reason'")
                    close(if (f.payload.size >= 2) f.payload.copyOfRange(0, 2) else ByteArray(0))
                    return null
                }

                OP_PING -> {
                    owedPong = f.payload
                    sendOwedPong()
                }

                OP_PONG -> answersPings = true

                OP_CONT, OP_TEXT, OP_BINARY -> {
                    if (f.fin && fragments.size() == 0) return f.payload
                    fragments.write(f.payload)
                    if (fragments.size() > MAX_MESSAGE_LEN) {
                        throw IOException("WS message too large: ${fragments.size()} bytes")
                    }
                    if (!f.fin) continue
                    val message = fragments.toByteArray()
                    fragments.reset()
                    return message
                }
            }
        }
        return null
    }

    /**
     * Says goodbye and drops the connection. When a write is stuck there is
     * nobody to say goodbye to, so the connection is dropped right away.
     */
    fun close() = close(ByteArray(0))

    private fun close(code: ByteArray) {
        closed = true
        if (!writeLock.tryLock()) {
            abort()
            return
        }
        try {
            if (released.get()) return
            runCatching { writeLocked(WsFraming.buildFrame(OP_CLOSE, code, 0, code.size, mask = true)) }
            released.set(true)
            // A TLS close writes too: count it, so that a stuck one is noticed.
            writingSince = stamp()
            stream.close()
        } finally {
            writingSince = 0L
            writeLock.unlock()
        }
    }

    /** Drops the connection without the closing handshake, releasing a stuck [send] as well. */
    fun abort() {
        closed = true
        released.set(true)
        stream.abort()
    }

    private class Frame(val opcode: Int, val payload: ByteArray, val fin: Boolean)

    @Throws(Exception::class)
    private fun readFrame(): Frame {
        val hdr = stream.readExactly(2)
        midMessage = true
        val fin = (hdr[0].toInt() and 0x80) != 0
        val opcode = hdr[0].toInt() and 0x0F
        var length = (hdr[1].toInt() and 0x7F).toLong()

        if (length == 126L) {
            val ext = stream.readExactly(2)
            length = ((ext[0].toInt() and 0xFF).toLong() shl 8) or (ext[1].toInt() and 0xFF).toLong()
        } else if (length == 127L) {
            val ext = stream.readExactly(8)
            length = 0
            for (b in ext) length = (length shl 8) or (b.toInt() and 0xFF).toLong()
        }

        if (length < 0 || length > MAX_MESSAGE_LEN) {
            throw IOException("WS frame too large: $length bytes")
        }

        val masked = (hdr[1].toInt() and 0x80) != 0
        val maskKey = if (masked) stream.readExactly(4) else null
        val payload = stream.readExactly(length.toInt())
        if (maskKey != null) WsFraming.xorMaskInto(payload, 0, payload.size, maskKey, payload, 0)
        midMessage = !fin || (opcode >= OP_CLOSE && fragments.size() > 0)
        return Frame(opcode, payload, fin)
    }

    private fun parseClose(payload: ByteArray?): Pair<Int?, String> {
        if (payload == null || payload.size < 2) return null to ""
        return runCatching {
            val code = ((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF)
            val text = String(payload, 2, payload.size - 2, Charsets.UTF_8)
            val name = CLOSE_REASONS[code]
            code to (if (name != null) "$text ($name)" else text)
        }.getOrDefault(null to "")
    }
}

/**
 * RFC 6455 frame encoding, split out from [RawWebSocket] so the wire format can
 * be unit-tested without a socket.
 */
internal object WsFraming {

    // One generator per thread: the shared SecureRandom is synchronized and
    // every outgoing frame needs a fresh mask.
    private val maskRng = object : ThreadLocal<java.security.SecureRandom>() {
        override fun initialValue() = java.security.SecureRandom()
    }

    fun xorMaskInto(
        data: ByteArray, off: Int, len: Int,
        mask: ByteArray, out: ByteArray, outOff: Int,
    ) {
        for (i in 0 until len) {
            out[outOff + i] = (data[off + i].toInt() xor mask[i and 3].toInt()).toByte()
        }
    }

    private fun newMaskKey(): ByteArray = ByteArray(4).also { maskRng.get()!!.nextBytes(it) }

    private fun frameSize(len: Int, mask: Boolean): Int =
        len + (if (mask) 4 else 0) + when {
            len < 126 -> 2
            len < 65536 -> 4
            else -> 10
        }

    fun buildFrame(
        opcode: Int,
        data: ByteArray,
        off: Int,
        len: Int,
        mask: Boolean,
        maskKey: ByteArray = newMaskKey(),
    ): ByteArray = ByteArray(frameSize(len, mask)).also {
        putFrame(it, 0, opcode, data, off, len, if (mask) maskKey else null)
    }

    /** One masked frame per part, back to back. */
    fun buildFrames(opcode: Int, parts: List<ByteArray>): ByteArray {
        val out = ByteArray(parts.sumOf { frameSize(it.size, mask = true) })
        var at = 0
        for (p in parts) at = putFrame(out, at, opcode, p, 0, p.size, newMaskKey())
        return out
    }

    /** Encodes a frame into [out] at [start] and returns the offset behind it. */
    private fun putFrame(
        out: ByteArray, start: Int, opcode: Int,
        data: ByteArray, off: Int, len: Int, maskKey: ByteArray?,
    ): Int {
        var p = start
        val maskBit = if (maskKey != null) 0x80 else 0
        out[p++] = (0x80 or opcode).toByte()
        when {
            len < 126 -> out[p++] = (maskBit or len).toByte()

            len < 65536 -> {
                out[p++] = (maskBit or 126).toByte()
                out[p++] = (len shr 8).toByte()
                out[p++] = len.toByte()
            }

            else -> {
                out[p++] = (maskBit or 127).toByte()
                for (shift in 56 downTo 0 step 8) out[p++] = (len.toLong() shr shift).toByte()
            }
        }
        if (maskKey == null) {
            System.arraycopy(data, off, out, p, len)
        } else {
            System.arraycopy(maskKey, 0, out, p, 4)
            p += 4
            xorMaskInto(data, off, len, maskKey, out, p)
        }
        return p + len
    }
}
