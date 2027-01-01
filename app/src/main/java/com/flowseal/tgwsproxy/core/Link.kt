package com.flowseal.tgwsproxy.core

import android.net.Network
import com.flowseal.tgwsproxy.net.RawWebSocket
import com.flowseal.tgwsproxy.net.SocketStream

/**
 * The Telegram side of a session: a WebSocket, or plain TCP for the last-resort
 * route. One thread calls [receive], another one sends; [abort] may come from
 * anywhere and releases both.
 */
interface Link {
    /** Next bytes from Telegram, or null when it hung up. */
    @Throws(Exception::class)
    fun receive(): ByteArray?

    @Throws(Exception::class)
    fun send(parts: List<ByteArray>)

    /** Says goodbye if possible; never waits for a write that is stuck. */
    fun close()

    /** Drops the connection at once. */
    fun abort()

    /** Deadline for [receive], 0 = none, which is the default. */
    fun setReadTimeout(ms: Int)

    /** When bytes last arrived, in [System.nanoTime]. */
    val lastReadNanos: Long

    /** When something was last sent, in [System.nanoTime]. */
    val lastSendNanos: Long

    /** How long the write in progress has been going on, ms; 0 when there is none. */
    fun writingForMs(now: Long): Long

    /** True while an incoming message has begun and is not complete yet. */
    val midMessage: Boolean get() = false

    /** Asks the other side for a sign of life; false when the protocol has no such thing. */
    fun ping(): Boolean = false

    /** How long such a request has been waiting for any reaction, ms; 0 when there is none. */
    fun silentAfterPingMs(now: Long): Long = 0L

    /** True once the other side has reacted to a [ping]. */
    val answersPings: Boolean get() = false

    val network: Network?
}

class WsLink(private val ws: RawWebSocket) : Link {
    init {
        // The deadline was for the handshake; sessions may be idle for hours.
        ws.setReadTimeout(0)
    }

    override fun receive(): ByteArray? = ws.recv()

    override fun send(parts: List<ByteArray>) {
        if (parts.size == 1) ws.send(parts[0]) else ws.sendBatch(parts)
    }

    override fun close() = ws.close()
    override fun abort() = ws.abort()
    override fun setReadTimeout(ms: Int) = ws.setReadTimeout(ms)
    override val lastReadNanos: Long get() = ws.lastReadNanos
    override val lastSendNanos: Long get() = ws.lastSendNanos
    override fun writingForMs(now: Long): Long = ws.writingForMs(now)
    override val midMessage: Boolean get() = ws.midMessage
    override fun ping(): Boolean {
        runCatching { ws.ping() }
        return true
    }

    override fun silentAfterPingMs(now: Long): Long = ws.silentAfterPingMs(now)
    override val answersPings: Boolean get() = ws.answersPings
    override val network: Network? get() = ws.network
}

class TcpLink(private val stream: SocketStream) : Link {
    private companion object {
        const val CHUNK = 64 * 1024
    }

    private val chunk = ByteArray(CHUNK)

    init {
        stream.setReadTimeout(0)
    }

    @Volatile
    private var writingSince = 0L

    @Volatile
    override var lastSendNanos: Long = System.nanoTime()
        private set

    override fun receive(): ByteArray? {
        val n = stream.read(chunk, 0, chunk.size)
        return if (n < 0) null else chunk.copyOf(n)
    }

    override fun send(parts: List<ByteArray>) {
        writingSince = System.nanoTime() or 1L
        try {
            for (p in parts) stream.write(p)
            stream.flush()
            lastSendNanos = System.nanoTime()
        } finally {
            writingSince = 0L
        }
    }

    override fun close() = stream.close()
    override fun abort() = stream.abort()
    override fun setReadTimeout(ms: Int) = stream.setReadTimeout(ms)
    override val lastReadNanos: Long get() = stream.lastReadNanos
    override fun writingForMs(now: Long): Long =
        writingSince.let { if (it == 0L) 0L else maxOf(1L, (now - it) / 1_000_000) }

    override val network: Network? get() = stream.network
}
