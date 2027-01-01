package com.flowseal.tgwsproxy.core

import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.EOFException
import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

/**
 * A WebSocket relay on loopback with a tiny Telegram behind it, so the engine
 * can be exercised end to end without any network: it takes the upgrade, reads
 * the obfuscated2 init and answers `req_pq_multi` with a `resPQ`. Packets that
 * start with [ECHO] are sent back as they are.
 *
 * The flags switch on the ways real networks misbehave.
 */
class FakeRelay(
    private val server: ServerSocket = ServerSocket(0, 64, InetAddress.getByName("127.0.0.1")),
) : Closeable {

    companion object {
        /** First word of a packet the fake server simply returns. */
        const val ECHO = 0x0ECE0ECE

        /** Plays Telegram's own WebSocket server; null where this port is not ours to open. */
        fun onTelegramPort(): FakeRelay? = runCatching {
            val dir = java.nio.file.Files.createTempDirectory("relay").toFile()
            val store = java.io.File(dir, "keys.p12")
            try {
                val keytool = java.io.File(System.getProperty("java.home"), "bin/keytool").path
                val p = ProcessBuilder(
                    keytool, "-genkeypair", "-alias", "t", "-keyalg", "RSA", "-keysize", "2048",
                    "-dname", "CN=localhost", "-validity", "30", "-storetype", "PKCS12",
                    "-keystore", store.path, "-storepass", "changeit",
                ).redirectErrorStream(true).start()
                p.inputStream.readBytes()
                check(p.waitFor() == 0)
                val keys = java.security.KeyStore.getInstance("PKCS12")
                store.inputStream().use { keys.load(it, "changeit".toCharArray()) }
                val kmf = javax.net.ssl.KeyManagerFactory.getInstance(
                    javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm(),
                )
                kmf.init(keys, "changeit".toCharArray())
                val ctx = javax.net.ssl.SSLContext.getInstance("TLS")
                ctx.init(kmf.keyManagers, null, null)
                FakeRelay(ctx.serverSocketFactory.createServerSocket(443, 64, InetAddress.getByName("127.0.0.1")))
            } finally {
                dir.deleteRecursively()
            }
        }.getOrNull()
    }

    /** Takes the upgrade and the data, never says a word: a frozen flow. */
    @Volatile
    var silent = false

    /** Hangs up on a connection that sent no init within this time (0 = never). */
    @Volatile
    var closeUnusedAfterMs = 0L

    /** Hangs up with a WebSocket CLOSE frame instead of just dropping TCP. */
    @Volatile
    var politeClose = false

    /** Stops reading after the upgrade, so the sender's buffers fill up. */
    @Volatile
    var stopReading = false

    /** Time before the upgrade is answered. */
    @Volatile
    var upgradeDelayMs = 0L

    /** Time Telegram takes to answer. */
    @Volatile
    var answerDelayMs = 0L

    /** Answers PINGs with a PONG, as RFC 6455 wants. */
    @Volatile
    var answerPings = true

    /** HTTP status instead of 101 when not 0. */
    @Volatile
    var rejectWith = 0

    private val sockets: MutableSet<Socket> =
        java.util.Collections.newSetFromMap(ConcurrentHashMap<Socket, Boolean>())

    val port: Int get() = server.localPort
    val url: String get() = "ws://127.0.0.1:$port"

    /** Connections that were upgraded. */
    val upgrades = AtomicInteger()

    /** Connections that carried an init. */
    val sessions = AtomicInteger()
    val pings = AtomicInteger()
    val requests = CopyOnWriteArrayList<String>()

    /** TCP connections the client side has not closed yet. */
    val open: Int get() = sockets.size

    init {
        Thread({
            while (!server.isClosed) {
                val s = runCatching { server.accept() }.getOrNull() ?: break
                sockets.add(s)
                Thread({ runCatching { serve(s) }; drop(s) }, "fake-relay").apply { isDaemon = true }.start()
            }
        }, "fake-relay-accept").apply { isDaemon = true }.start()
    }

    private fun drop(s: Socket) {
        sockets.remove(s)
        runCatching { s.close() }
    }

    /** Resets every open connection, as a network switch or a server restart does. */
    fun dropAll() {
        for (s in sockets.toList()) drop(s)
    }

    override fun close() {
        runCatching { server.close() }
        dropAll()
    }

    private fun serve(s: Socket) {
        val input = s.getInputStream().buffered(64 * 1024)
        requests.add(readHead(input).lineSequence().first())
        if (upgradeDelayMs > 0) Thread.sleep(upgradeDelayMs)
        if (rejectWith != 0) {
            s.getOutputStream().write("HTTP/1.1 $rejectWith Nope\r\nContent-Length: 0\r\n\r\n".toByteArray())
            return
        }
        s.getOutputStream().write(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".toByteArray()
        )
        upgrades.incrementAndGet()

        if (stopReading) {
            // Keep the connection, read nothing; ends when the test drops it.
            while (!s.isClosed) Thread.sleep(20)
            return
        }

        if (closeUnusedAfterMs > 0) s.soTimeout = closeUnusedAfterMs.toInt()
        var dec: Crypto.CtrStream? = null
        var enc: Crypto.CtrStream? = null
        val plain = ByteArrayOutputStream()
        while (true) {
            val (op, payload) = try {
                readFrame(input)
            } catch (e: java.net.SocketTimeoutException) {
                if (politeClose) {
                    write(s, 0x8, byteArrayOf(0x03, 0xE9.toByte()))
                    // A real server waits for the other side before it hangs up.
                    s.soTimeout = 10_000
                    while (input.read() >= 0) { /* until the client closes */ }
                }
                return
            }
            when (op) {
                0x8 -> {
                    write(s, 0x8, payload)
                    return
                }
                0x9 -> {
                    pings.incrementAndGet()
                    if (answerPings) write(s, 0xA, payload)
                    continue
                }
                0xA -> continue
            }

            if (dec == null) {
                s.soTimeout = 0
                sessions.incrementAndGet()
                dec = Crypto.CtrStream(payload.copyOfRange(8, 40), payload.copyOfRange(40, 56))
                dec.skip(64)
                val rev = Crypto.reversed(payload.copyOfRange(8, 56))
                enc = Crypto.CtrStream(rev.copyOfRange(0, 32), rev.copyOfRange(32, 48))
                if (payload.size > 64) plain.write(dec.update(payload, 64, payload.size - 64))
            } else {
                plain.write(dec.update(payload))
            }
            if (silent) {
                plain.reset()
                continue
            }

            var buf = plain.toByteArray()
            while (true) {
                val packet = Abridged.first(buf) ?: break
                buf = buf.copyOfRange(packet.total, buf.size)
                val reply = answer(packet.payload) ?: continue
                if (answerDelayMs > 0) Thread.sleep(answerDelayMs)
                write(s, 0x2, enc!!.update(Abridged.frame(reply)))
            }
            plain.reset()
            plain.write(buf)
        }
    }

    private fun answer(packet: ByteArray): ByteArray? {
        if (packet.size >= 4 && intLe(packet, 0) == ECHO) return packet
        // Unencrypted message: auth_key_id, msg_id, length, constructor.
        if (packet.size >= 24 && intLe(packet, 20) == 0xBE7E8EF1.toInt()) {
            val out = ByteArray(20 + 24)
            putIntLe(out, 16, 24)
            putIntLe(out, 20, 0x05162463)
            System.arraycopy(packet, 24, out, 24, 16)
            return out
        }
        return null
    }

    private fun write(s: Socket, op: Int, payload: ByteArray) {
        val out = ByteArrayOutputStream()
        out.write(0x80 or op)
        when {
            payload.size < 126 -> out.write(payload.size)
            payload.size < 65536 -> {
                out.write(126); out.write(payload.size shr 8); out.write(payload.size)
            }
            else -> {
                out.write(127)
                for (i in 7 downTo 0) out.write(((payload.size.toLong() shr (8 * i)) and 0xFF).toInt())
            }
        }
        out.write(payload)
        synchronized(s) { s.getOutputStream().write(out.toByteArray()) }
    }

    private fun readHead(input: InputStream): String {
        val sb = StringBuilder()
        while (!sb.endsWith("\r\n\r\n")) {
            val b = input.read()
            if (b < 0) throw EOFException()
            sb.append(b.toChar())
        }
        return sb.toString()
    }

    private fun readFrame(input: InputStream): Pair<Int, ByteArray> {
        val b0 = must(input)
        val b1 = must(input)
        var len = (b1 and 0x7F).toLong()
        if (len == 126L) len = ((must(input) shl 8) or must(input)).toLong()
        else if (len == 127L) {
            len = 0
            repeat(8) { len = (len shl 8) or must(input).toLong() }
        }
        val mask = ByteArray(4)
        if (b1 and 0x80 != 0) for (i in 0 until 4) mask[i] = must(input).toByte()
        val data = ByteArray(len.toInt())
        var got = 0
        while (got < data.size) {
            val n = input.read(data, got, data.size - got)
            if (n < 0) throw EOFException()
            got += n
        }
        for (i in data.indices) data[i] = (data[i].toInt() xor mask[i and 3].toInt()).toByte()
        return (b0 and 0x0F) to data
    }

    private fun must(input: InputStream): Int {
        val b = input.read()
        if (b < 0) throw EOFException()
        return b
    }

    private fun intLe(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xFF) or ((b[off + 1].toInt() and 0xFF) shl 8) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or ((b[off + 3].toInt() and 0xFF) shl 24)

    private fun putIntLe(b: ByteArray, off: Int, v: Int) {
        for (i in 0 until 4) b[off + i] = (v shr (8 * i)).toByte()
    }
}

/** MTProto "abridged" framing. */
object Abridged {
    class Packet(val payload: ByteArray, val total: Int)

    fun frame(payload: ByteArray): ByteArray {
        require(payload.size % 4 == 0)
        val words = payload.size / 4
        val head = if (words < 0x7F) byteArrayOf(words.toByte())
        else byteArrayOf(0x7F, words.toByte(), (words shr 8).toByte(), (words shr 16).toByte())
        return head + payload
    }

    fun first(buf: ByteArray): Packet? {
        if (buf.isEmpty()) return null
        val h = buf[0].toInt() and 0x7F
        val head: Int
        val len: Int
        if (h == 0x7F) {
            if (buf.size < 4) return null
            head = 4
            len = ((buf[1].toInt() and 0xFF) or ((buf[2].toInt() and 0xFF) shl 8) or ((buf[3].toInt() and 0xFF) shl 16)) * 4
        } else {
            head = 1
            len = h * 4
        }
        if (buf.size < head + len) return null
        return Packet(buf.copyOfRange(head, head + len), head + len)
    }
}

/** Talks to the proxy the way the Telegram app does: obfuscated2 with the secret. */
class FakeTelegram(port: Int, secretHex: String, dcIdx: Int = 2, timeoutMs: Int = 10_000) : Closeable {
    val socket = Socket("127.0.0.1", port).apply { soTimeout = timeoutMs; tcpNoDelay = true }
    private val enc: Crypto.CtrStream
    private val dec: Crypto.CtrStream
    private val pending = ByteArrayOutputStream()

    init {
        val secret = Const.fromHex(secretHex)
        val init = Obfuscated.buildClientInit(secret, Const.PROTO_TAG_ABRIDGED, dcIdx)
        enc = Crypto.CtrStream(Crypto.sha256(init.copyOfRange(8, 40), secret), init.copyOfRange(40, 56))
        enc.skip(64)
        val rev = Crypto.reversed(init.copyOfRange(8, 56))
        dec = Crypto.CtrStream(Crypto.sha256(rev.copyOfRange(0, 32), secret), rev.copyOfRange(32, 48))
        socket.getOutputStream().write(init)
    }

    fun send(payload: ByteArray) {
        socket.getOutputStream().write(enc.update(Abridged.frame(payload)))
    }

    /** Next packet from the server, or null when the proxy hung up. */
    fun receive(): ByteArray? {
        val chunk = ByteArray(64 * 1024)
        while (true) {
            val buf = pending.toByteArray()
            val p = Abridged.first(buf)
            if (p != null) {
                pending.reset()
                pending.write(buf, p.total, buf.size - p.total)
                return p.payload
            }
            val n = socket.getInputStream().read(chunk)
            if (n < 0) return null
            pending.write(dec.update(chunk, 0, n))
        }
    }

    /** One req_pq_multi round trip; true when a resPQ came back. */
    fun ping(): Boolean {
        send(MtprotoProbe.reqPqPacket().let { it.copyOfRange(1, it.size) })
        val answer = receive() ?: return false
        return MtprotoProbe.isResPq(Abridged.frame(answer))
    }

    /** Sends [size] random bytes and expects the same back. */
    fun echo(size: Int): Boolean {
        val data = ByteArray(size)
        java.util.Random().nextBytes(data)
        for (i in 0 until 4) data[i] = (FakeRelay.ECHO shr (8 * i)).toByte()
        send(data)
        return receive()?.contentEquals(data) == true
    }

    /** True when the proxy closes the connection within [ms]. */
    fun closedWithin(ms: Int): Boolean {
        socket.soTimeout = ms
        return try {
            val b = ByteArray(1024)
            while (true) if (socket.getInputStream().read(b) < 0) return true
            @Suppress("UNREACHABLE_CODE")
            false
        } catch (e: java.net.SocketTimeoutException) {
            false
        } catch (e: java.io.IOException) {
            true
        }
    }

    override fun close() {
        runCatching { socket.close() }
    }
}

/** Polls [check] until it holds or [ms] pass. */
fun eventually(ms: Long = 5_000, check: () -> Boolean): Boolean {
    val end = System.currentTimeMillis() + ms
    while (System.currentTimeMillis() < end) {
        if (check()) return true
        Thread.sleep(20)
    }
    return check()
}
