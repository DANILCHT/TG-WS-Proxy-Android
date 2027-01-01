package com.flowseal.tgwsproxy.net

import android.net.Network
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Socket
import java.net.SocketTimeoutException

/**
 * Blocking byte stream abstraction that mirrors the pieces of asyncio's
 * StreamReader/StreamWriter pair this project uses. Implemented by the plain
 * client socket and by [FakeTlsStream].
 */
interface DataStream {
    /** Reads up to [len] bytes into [dest]; returns -1 on EOF, never 0. */
    fun read(dest: ByteArray, off: Int, len: Int): Int

    /** Reads exactly [n] bytes or throws [EOFException]. */
    fun readExactly(n: Int): ByteArray

    fun write(data: ByteArray, off: Int, len: Int)

    fun write(data: ByteArray) = write(data, 0, data.size)

    fun flush()

    fun close()

    /** Read timeout in ms for subsequent reads (0 = infinite). */
    fun setReadTimeout(ms: Int)

    /**
     * False when the other side is known to have hung up. Takes about a
     * millisecond on a quiet connection and keeps whatever arrives for the next
     * read. Only for the thread that reads from this stream.
     */
    fun isAlive(): Boolean
}

/**
 * Buffered stream over a socket. Keeps its own buffer so that [readExactly],
 * [readLine] and bulk [read] can be mixed without losing bytes.
 */
class SocketStream(
    private val socket: Socket,
    bufferSize: Int = 32 * 1024,
    /**
     * The TCP socket underneath when [socket] is a TLS one. Closing it is the
     * only way to free a thread stuck in a TLS write (the TLS close waits for
     * that write), and on Android 8.0 only it honours read timeouts.
     */
    private val carrier: Socket? = null,
) : DataStream {

    private companion object {
        const val PROBE_TIMEOUT_MS = 1
        const val MAX_EMPTY_READS = 1_000
    }

    private val input: InputStream = socket.getInputStream()
    private val output: OutputStream = socket.getOutputStream()
    private val buf = ByteArray(bufferSize)
    private var pos = 0
    private var limit = 0
    private var readTimeoutMs = runCatching { (carrier ?: socket).soTimeout }.getOrDefault(0)

    /** When the last byte arrived. */
    @Volatile
    var lastReadNanos: Long = System.nanoTime()
        private set

    /** False once either side of this socket was closed by us. */
    val isOpen: Boolean
        get() = !socket.isClosed && !socket.isInputShutdown && !socket.isOutputShutdown &&
            carrier?.isClosed != true

    /** The network the connection runs over, null when unknown. */
    val network: Network?
        get() = ((carrier ?: socket) as? UpstreamSocket)?.network

    private fun buffered(): Int = limit - pos

    /**
     * Blocks until there is data or EOF. Some TLS sockets (Conscrypt on
     * Android 8) return 0 for a record without application data, which must not
     * be taken for the end of the stream.
     */
    private fun readSome(dest: ByteArray, off: Int, len: Int): Int {
        repeat(MAX_EMPTY_READS) {
            val n = input.read(dest, off, len)
            if (n != 0) {
                if (n > 0) lastReadNanos = System.nanoTime()
                return n
            }
        }
        throw IOException("the socket keeps returning empty reads")
    }

    private fun fill(): Boolean {
        pos = 0
        limit = 0
        val n = readSome(buf, 0, buf.size)
        if (n < 0) return false
        limit = n
        return true
    }

    override fun read(dest: ByteArray, off: Int, len: Int): Int {
        if (len == 0) return 0
        val have = buffered()
        if (have > 0) {
            val n = minOf(have, len)
            System.arraycopy(buf, pos, dest, off, n)
            pos += n
            return n
        }
        return readSome(dest, off, len)
    }

    override fun readExactly(n: Int): ByteArray {
        val out = ByteArray(n)
        var got = 0
        while (got < n) {
            if (buffered() == 0) {
                val want = n - got
                if (want >= buf.size) {
                    val direct = readSome(out, got, want)
                    if (direct < 0) throw EOFException("expected $n bytes, got $got")
                    got += direct
                    continue
                }
                // Small reads (frame headers above all) go through the buffer:
                // one system call instead of one per field.
                if (!fill()) throw EOFException("expected $n bytes, got $got")
            }
            val take = minOf(buffered(), n - got)
            System.arraycopy(buf, pos, out, got, take)
            pos += take
            got += take
        }
        return out
    }

    /**
     * Reads a line terminated by \n (not included), or null on EOF. A line
     * longer than [maxLen] is an error: cutting it would turn its tail into the
     * next line.
     */
    fun readLine(maxLen: Int = 1024): String? {
        val sb = StringBuilder()
        while (true) {
            if (buffered() == 0 && !fill()) {
                return if (sb.isEmpty()) null else sb.toString()
            }
            val b = buf[pos++]
            if (b == '\n'.code.toByte()) return sb.toString()
            if (sb.length >= maxLen) throw IOException("line longer than $maxLen bytes")
            sb.append((b.toInt() and 0xFF).toChar())
        }
    }

    override fun isAlive(): Boolean {
        if (buffered() > 0) return true
        if (!isOpen) return false
        val normal = readTimeoutMs
        return try {
            setReadTimeout(PROBE_TIMEOUT_MS)
            fill()
        } catch (e: SocketTimeoutException) {
            true
        } catch (e: Exception) {
            false
        } finally {
            setReadTimeout(normal)
        }
    }

    /** The next byte if it has already been received, or -1. */
    fun peek(): Int = if (buffered() > 0) buf[pos].toInt() and 0xFF else -1

    override fun write(data: ByteArray, off: Int, len: Int) = output.write(data, off, len)

    override fun flush() = output.flush()

    override fun close() {
        runCatching { socket.close() }
        carrier?.let { runCatching { it.close() } }
    }

    /** Like [close], but without a goodbye, and never waits for a write in progress. */
    fun abort() {
        carrier?.let { runCatching { it.close() } }
        runCatching { socket.close() }
    }

    override fun setReadTimeout(ms: Int) {
        readTimeoutMs = ms
        runCatching { socket.soTimeout = ms }
        carrier?.let { runCatching { it.soTimeout = ms } }
    }
}
