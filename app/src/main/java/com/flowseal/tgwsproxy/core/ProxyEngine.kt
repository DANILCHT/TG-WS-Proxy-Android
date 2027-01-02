package com.flowseal.tgwsproxy.core

import com.flowseal.tgwsproxy.net.DataStream
import com.flowseal.tgwsproxy.net.Dns
import com.flowseal.tgwsproxy.net.FakeTls
import com.flowseal.tgwsproxy.net.FakeTlsStream
import com.flowseal.tgwsproxy.net.SocketStream
import com.flowseal.tgwsproxy.net.Tls
import java.io.EOFException
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/**
 * Port of proxy/tg_ws_proxy.py — the MTProto listener, obfuscated handshake
 * parsing, DC routing and the WS/fallback decision logic.
 *
 * Unlike the desktop version it can also wait: in [Mode.STANDBY] only the
 * listening socket is open, which costs nothing, and the first connection with
 * the right secret wakes the rest up. An engine runs once; after [stop] a new
 * one is needed.
 */
class ProxyEngine(
    val config: ProxyConfig,
    private val owner: Owner = object : Owner {},
    /** How long a connection that may not wake the proxy is kept waiting. */
    private val holdMs: Long = HOLD_MS,
) {

    companion object {
        /** Pause before the listening socket is opened again, doubling up to the maximum. */
        private const val LISTENER_RETRY_MS = 500L
        private const val LISTENER_RETRY_MAX_MS = 15_000L
        private const val STATS_INTERVAL_MS = 60_000L
        private const val HOUSEKEEPING_INTERVAL_MS = 5_000L
        private const val HANDSHAKE_READ_TIMEOUT_MS = 10_000

        /** Each one takes two threads; Telegram itself uses a few dozen at most. */
        private const val MAX_CLIENTS = 512

        /** How long [stop] waits for the sessions to end. */
        private const val STOP_WAIT_MS = 1_500L

        /**
         * In the background Telegram tries again 4 s after its connection was
         * closed, but waits half a minute for an answer, so keeping it waiting
         * is what costs the least. It also covers the time Telegram needs to
         * show up on the screen after it has started to connect.
         */
        private const val HOLD_MS = 28_000L
        private const val ASK_AGAIN_MS = 300L
        private const val ASK_AGAIN_MAX_MS = 5_000L
    }

    enum class Mode { STOPPED, STANDBY, ACTIVE }

    /** Whoever runs the engine, on Android the service. Called on the engine's threads. */
    interface Owner {
        /**
         * In standby a client with the right secret turned up. True wakes the
         * proxy for it. Otherwise the client has to wait and the question is
         * repeated from time to time, then with [arrival] off.
         */
        fun admit(fromThisDevice: Boolean, arrival: Boolean): Boolean = true

        /** [mode] has changed. */
        fun onModeChanged() {}

        /** A client is being served; called about once a second per connection while data moves. */
        fun onActivity(fromThisDevice: Boolean) {}

        /** CF proxy domains given to [saveDomains] earlier. */
        fun savedDomains(): CfDomainRefresher.Saved? = null
        fun saveDomains(saved: CfDomainRefresher.Saved) {}
    }

    private val workers = ThreadPoolExecutor(
        0, MAX_CLIENTS, 30L, TimeUnit.SECONDS, SynchronousQueue(), daemonThreads("session"),
    )
    private val poolExecutor = ThreadPoolExecutor(
        6, 6, 30L, TimeUnit.SECONDS, LinkedBlockingQueue(), daemonThreads("tg-ws-pool"),
    ).apply { allowCoreThreadTimeOut(true) }

    // Route attempts race each other, so they need their own threads; bounded
    // so a burst of Telegram connections cannot spawn threads without limit.
    private val connectExecutor = ThreadPoolExecutor(
        0, 256, 30L, TimeUnit.SECONDS, SynchronousQueue(), daemonThreads("tg-ws-connect"),
    )

    private val sessions = Sessions { remote -> owner.onActivity(fromThisDevice = !remote) }
    private val wsPool = WsPool(poolExecutor)
    private val relayPool = RelayPool(poolExecutor)
    private val router = Router(config, wsPool, relayPool, connectExecutor, sessions)
    private val domainRefresher = CfDomainRefresher(owner::savedDomains, owner::saveDomains)

    /** Settings as saved; [config] gets the per-network overrides on top. */
    private val baseConfig: ProxyConfig = config.copy()

    /** Sockets of every connected client, so that [stop] can close them. */
    private val clients: MutableSet<Socket> =
        java.util.Collections.newSetFromMap(ConcurrentHashMap<Socket, Boolean>())

    /** Notified when the proxy leaves the standby, see [admitted]. */
    private val standbyOver = Object()

    /** Serializes the mode changes. */
    private val lifecycle = Any()
    private var used = false // guarded by lifecycle

    /** The network that the learned routes and cooldowns are about. */
    private var learnedOn: String? = null // guarded by lifecycle

    @Volatile
    private var serverSocket: ServerSocket? = null

    @Volatile
    private var acceptThread: Thread? = null

    @Volatile
    private var houseKeeper: Thread? = null

    @Volatile
    var mode: Mode = Mode.STOPPED
        private set

    /** Why nobody can connect at the moment, null when all is well. */
    @Volatile
    var lastError: String? = null
        private set

    /** True from [start] to [stop], in standby too. */
    val isRunning: Boolean
        get() = mode != Mode.STOPPED

    /** Number of Telegram connections being served. */
    val sessionCount: Int
        get() = sessions.size

    // ---------------------------------------------------------------- lifecycle

    /**
     * Opens the listening socket; with [active] off the rest waits for the first
     * client or [resume]. Throws if the port cannot be bound.
     */
    @Throws(Exception::class)
    fun start(active: Boolean = true) {
        synchronized(lifecycle) {
            check(!used) { "an engine can only be started once" }
            used = true
            val secret = Const.fromHex(config.secret)
            try {
                serverSocket = bind()
            } catch (e: Exception) {
                shutdownExecutors()
                throw e
            }
            Stats.reset()
            mode = Mode.STANDBY
            logBanner()
            if (active) activate()
            acceptThread = Thread({ acceptLoop(secret) }, "tg-ws-accept").apply {
                isDaemon = true
                start()
            }
        }
        owner.onModeChanged()
    }

    /** Wakes the proxy up. Returns true when it is active afterwards. */
    fun resume(): Boolean {
        synchronized(lifecycle) {
            if (mode != Mode.STANDBY) return mode == Mode.ACTIVE
            Logger.i("Waking up")
            activate()
        }
        owner.onModeChanged()
        return true
    }

    /** Closes every connection and goes back to waiting for a client. */
    fun suspend() {
        synchronized(lifecycle) {
            if (mode != Mode.ACTIVE) return
            mode = Mode.STANDBY
            deactivate("proxy went to standby")
            Logger.i("Standby. Stats: ${Stats.summary()}")
        }
        owner.onModeChanged()
    }

    fun stop() {
        synchronized(lifecycle) {
            used = true
            if (mode == Mode.STOPPED) return
            Logger.i("Stopping proxy")
            val wasActive = mode == Mode.ACTIVE
            mode = Mode.STOPPED
            runCatching { serverSocket?.close() }
            serverSocket = null
            acceptThread?.interrupt()
            synchronized(standbyOver) { standbyOver.notifyAll() }
            if (wasActive) deactivate("proxy stopped")
            closeClients()
            sessions.shutdown()
            shutdownExecutors()
            lastError = null
        }
        // So that the port and the counters are settled for the next engine: a
        // thread inside accept() keeps the socket open until it is out of there.
        runCatching {
            acceptThread?.join(STOP_WAIT_MS)
            workers.awaitTermination(STOP_WAIT_MS, TimeUnit.MILLISECONDS)
        }
        Logger.i("Proxy stopped. Final stats: ${Stats.summary()}")
        owner.onModeChanged()
    }

    private fun shutdownExecutors() {
        workers.shutdownNow()
        poolExecutor.shutdownNow()
        connectExecutor.shutdownNow()
    }

    private fun closeClients() {
        for (c in clients) runCatching { c.close() }
    }

    /** STANDBY -> ACTIVE. Opens nothing on this thread, so it is quick. */
    private fun activate() {
        // Learned routes stay valid when the proxy only took a nap on the same network.
        val network = NetworkBinder.current()
        if (network == null || network != learnedOn) forgetNetwork()
        learnedOn = network

        val workerHosts = config.relayEndpoints().filter { it.cloudflare }.map { it.host }.toSet()
        // Inside a VPN tunnel the VPN's own (often fake-IP) answers must stand.
        Dns.expectCloudflare = { h ->
            (h.endsWith(".workers.dev") || h in workerHosts || Balancer.covers(h)) &&
                !NetworkBinder.insideVpn()
        }

        NetworkBinder.configure(config.bypassVpn)
        // Must happen before the warmup below, which opens sockets immediately.
        applyNetworkProfile()

        val userCfDomains = config.cfproxyUserDomains
        if (userCfDomains.isNotEmpty()) {
            Balancer.updateDomainsList(userCfDomains)
        } else if (config.fallbackCfproxy) {
            domainRefresher.start()
        }

        sessions.reopen()
        mode = Mode.ACTIVE
        synchronized(standbyOver) { standbyOver.notifyAll() }
        houseKeeper = Thread({ houseKeepingLoop() }, "tg-ws-housekeeping").apply {
            isDaemon = true
            start()
        }
        Logger.i("Network: ${NetworkBinder.activeTransport()}, VPN bypass: ${NetworkBinder.describe()}")
        warmup()
        NetworkBinder.watch(::onNetworkChanged)
    }

    /** ACTIVE -> anything else; [mode] has been set already. */
    private fun deactivate(why: String) {
        NetworkBinder.unwatch()
        domainRefresher.stop()
        houseKeeper?.interrupt()
        houseKeeper = null
        sessions.close(why)
        closeClients()
        wsPool.reset()
        relayPool.reset()
    }

    private fun warmup() {
        wsPool.warmup()
        relayPool.warmup(config.relayEndpoints(), allDcs = config.relayFirst)
    }

    private fun forgetNetwork() {
        Dns.clear()
        router.reset()
        CfModes.reset()
    }

    /**
     * Re-derives the per-network overrides from [baseConfig]: on mobile data
     * the TLS split and fronting-first are forced when the user allowed that.
     */
    private fun applyNetworkProfile() {
        config.fragmentClientHello = baseConfig.fragmentClientHello
        config.frontingFirst = baseConfig.frontingFirst
        val forced = config.applyMobileProfile(NetworkBinder.isCellular())
        Tls.configure(config)
        wsPool.configure(config)
        relayPool.configure(config)
        if (forced) Logger.i("Mobile data active: TLS split + fronting-first forced")
    }

    /**
     * Every pooled socket, cooldown and learned route belongs to the previous
     * network; keeping them means a long stall on the first new connections.
     */
    private fun onNetworkChanged(change: NetworkBinder.Change) {
        synchronized(lifecycle) {
            if (mode != Mode.ACTIVE) return
            forgetNetwork()
            learnedOn = NetworkBinder.current()
            wsPool.flush()
            relayPool.flush()
            applyNetworkProfile()
            // Last, because Telegram reconnects right away.
            val inUse = sessions.size > 0
            sessions.onNetworkChanged(change)
            if (!change.online) return
            Logger.i("Network: ${NetworkBinder.activeTransport()}, VPN bypass: ${NetworkBinder.describe()}")
            if (inUse) warmup()
        }
    }

    // ---------------------------------------------------------- listening socket

    private fun bind(): ServerSocket {
        val server = ServerSocket()
        try {
            server.reuseAddress = true
            val addr = if (config.host == "0.0.0.0") {
                InetSocketAddress(config.port)
            } else {
                InetSocketAddress(InetAddress.getByName(config.host), config.port)
            }
            server.bind(addr, 256)
            return server
        } catch (e: Exception) {
            runCatching { server.close() }
            throw e
        }
    }

    /** The secret is not written out: logs end up in chats and bug reports. */
    private fun logBanner() {
        val ftls = config.fakeTlsDomain
        Logger.i("=".repeat(60))
        Logger.i("  Telegram MTProto WS Bridge Proxy")
        Logger.i("  Listening on   ${config.host}:${config.port}")
        if (ftls.isNotEmpty()) Logger.i("  Fake TLS:      $ftls")
        Logger.i("  Target DC IPs:")
        for (dc in config.dcRedirects.keys.sorted()) {
            Logger.i("    DC$dc: ${config.dcRedirects[dc]}")
        }
        if (config.fallbackCfproxy) {
            val userDomain = if (config.cfproxyUserDomains.isNotEmpty()) {
                config.cfproxyUserDomains.joinToString(", ")
            } else {
                "auto"
            }
            Logger.i("  CF proxy:      enabled ($userDomain)")
        }
        if (config.cfproxyWorkerDomains.isNotEmpty()) {
            Logger.i("  CF worker:     enabled (${config.cfproxyWorkerDomains.joinToString(", ")})")
        }
        if (config.fallbackCfproxy || config.cfproxyWorkerDomains.isNotEmpty()) {
            Logger.i(
                "  CF transport:  " +
                    if (config.disableSecure) "HTTP :80 only (no secure)" else "auto (HTTP :80 + TLS :443, remembers what works)"
            )
        }
        val relays = RelayEndpoint.parseList(config.relays)
        if (relays.isNotEmpty()) {
            Logger.i(
                "  Relays:        ${relays.joinToString(", ")}" +
                    if (config.relayFirst) " (first)" else ""
            )
        }
        Logger.i("  TLS verify:    ${if (config.verifyTls) "on" else "off"}")
        Logger.i(
            "  TLS split:     " + when {
                !config.fragmentClientHello -> "disabled"
                !Tls.canSplitHandshake -> "not possible on this Android version"
                else -> "ClientHello in 2 TCP segments" +
                    (if (config.fragmentDelayMs > 0) " (+${config.fragmentDelayMs}ms)" else "") +
                    ", never to a relay"
            }
        )
        if (config.frontingFirst) Logger.i("  Fronting SNI:  ${config.frontingSni} (first attempt)")
        Logger.i("=".repeat(60))
    }

    // -------------------------------------------------------------- accept loop

    private fun acceptLoop(secret: ByteArray) {
        try {
            while (mode != Mode.STOPPED) {
                val client = try {
                    serverSocket?.accept() ?: return
                } catch (e: Exception) {
                    if (mode == Mode.STOPPED) return
                    reopenListener(e)
                    continue
                }
                clients.add(client)
                try {
                    workers.execute { handleClient(client, secret) }
                } catch (e: RejectedExecutionException) {
                    if (mode != Mode.STOPPED) Logger.w("Too many connections (${clients.size}), refusing one")
                    drop(client)
                }
                // stop() may have gone through the sockets before this one was added.
                if (mode == Mode.STOPPED) drop(client)
            }
        } catch (_: InterruptedException) {
            // stop()
        }
    }

    private fun drop(client: Socket) {
        clients.remove(client)
        runCatching { client.close() }
    }

    /**
     * The system can take the listening socket away, e.g. when it freezes the
     * app. Tries until it is back: the service is still there and looks fine,
     * so giving up would leave Telegram without a proxy for no visible reason.
     */
    private fun reopenListener(cause: Exception) {
        runCatching { serverSocket?.close() }
        Logger.w("Listening socket died ($cause), opening it again")
        var pause = LISTENER_RETRY_MS
        while (mode != Mode.STOPPED) {
            try {
                val server = bind()
                serverSocket = server
                if (mode == Mode.STOPPED) {
                    runCatching { server.close() }
                    return
                }
                Logger.i("Listening on ${config.host}:${config.port} again")
                if (lastError != null) {
                    lastError = null
                    owner.onModeChanged()
                }
                return
            } catch (e: Exception) {
                if (lastError == null) {
                    lastError = "Port ${config.port}: ${e.message ?: e}"
                    Logger.e("Cannot listen on ${config.host}:${config.port}, still trying", e)
                    owner.onModeChanged()
                }
            }
            Thread.sleep(pause)
            pause = minOf(pause * 2, LISTENER_RETRY_MAX_MS)
        }
    }

    private fun houseKeepingLoop() {
        val me = Thread.currentThread()
        var lastStats = System.currentTimeMillis()
        var reported = 0L
        while (houseKeeper === me || houseKeeper == null) {
            try {
                Thread.sleep(HOUSEKEEPING_INTERVAL_MS)
            } catch (_: InterruptedException) {
                return
            }
            if (mode != Mode.ACTIVE) return
            runCatching { wsPool.sweep() }
            runCatching { relayPool.sweep() }
            runCatching { router.maintain() }

            val now = System.currentTimeMillis()
            if (now - lastStats !in 0 until STATS_INTERVAL_MS) {
                lastStats = now
                // Nothing new when nothing happened; leave room in the log for what matters.
                val activity = Stats.connectionsTotal.get() + Stats.bytesUp.get() + Stats.bytesDown.get()
                if (activity == reported) continue
                reported = activity
                Logger.i(
                    "stats: ${Stats.summary()} | ws_bl: ${router.blacklistSummary(now)} " +
                        "| routes: ${router.routeSummary()} | cf: ${CfModes.describe(now)}"
                )
            }
        }
    }

    // ------------------------------------------------------- handshake handling

    private class ClientInit(
        val handshake: ByteArray,
        val stream: DataStream,
        val label: String,
    )

    /** Port of _read_client_init: PROXY protocol, Fake TLS, or plain obfs2. */
    private fun readClientInit(
        stream: SocketStream,
        secret: ByteArray,
        labelIn: String,
        masking: String,
    ): ClientInit? {
        var label = labelIn

        if (config.proxyProtocol) {
            val ppLine = try {
                stream.readLine()
            } catch (e: Exception) {
                Logger.d("[$label] disconnected during PROXY header")
                return null
            } ?: run {
                Logger.d("[$label] disconnected during PROXY header")
                return null
            }
            val ppText = ppLine.trim()
            if (ppText.startsWith("PROXY ")) {
                val parts = ppText.split(" ")
                if (parts.size >= 6) label = "${parts[2]}:${parts[4]}"
                Logger.d("[$label] PROXY protocol: $ppText")
            } else {
                Logger.d("[$label] expected PROXY header, got: ${ppText.take(60)}")
            }
        }

        val firstByte = try {
            stream.readExactly(1)
        } catch (e: EOFException) {
            Logger.d("[$label] client disconnected before handshake")
            return null
        }

        val first = firstByte[0].toInt() and 0xFF

        if (first == FakeTls.TLS_RECORD_HANDSHAKE && masking.isNotEmpty()) {
            val hdrRest = try {
                stream.readExactly(4)
            } catch (e: EOFException) {
                Logger.d("[$label] incomplete TLS record header")
                return null
            }
            val tlsHeader = firstByte + hdrRest
            val recordLen = ((tlsHeader[3].toInt() and 0xFF) shl 8) or (tlsHeader[4].toInt() and 0xFF)

            val recordBody = try {
                stream.readExactly(recordLen)
            } catch (e: EOFException) {
                Logger.d("[$label] incomplete TLS record body")
                return null
            }

            val clientHello = tlsHeader + recordBody
            val tlsResult = FakeTls.verifyClientHello(clientHello, secret)

            if (tlsResult == null) {
                Logger.d(
                    "[$label] Fake TLS verify failed (size=${clientHello.size} " +
                        "rec=$recordLen) -> masking"
                )
                FakeTls.proxyToMaskingDomain(stream, clientHello, masking, label)
                return null
            }

            Logger.d("[$label] Fake TLS handshake ok (ts=${tlsResult.timestamp})")

            val serverHello = FakeTls.buildServerHello(
                secret, tlsResult.clientRandom, tlsResult.sessionId,
            )
            stream.write(serverHello)
            stream.flush()

            val tlsStream = FakeTlsStream(stream)
            val handshake = try {
                tlsStream.readExactly(Const.HANDSHAKE_LEN)
            } catch (e: EOFException) {
                Logger.d("[$label] incomplete obfs2 init inside TLS")
                return null
            }
            return ClientInit(handshake, tlsStream, label)
        }

        if (masking.isNotEmpty()) {
            Logger.d("[$label] non-TLS byte 0x%02X -> HTTP redirect".format(first))
            val redirect = (
                "HTTP/1.1 301 Moved Permanently\r\n" +
                    "Location: https://$masking/\r\n" +
                    "Content-Length: 0\r\n" +
                    "Connection: close\r\n\r\n"
                ).toByteArray(Charsets.ISO_8859_1)
            runCatching {
                stream.write(redirect)
                stream.flush()
            }
            return null
        }

        val rest = try {
            stream.readExactly(Const.HANDSHAKE_LEN - 1)
        } catch (e: EOFException) {
            Logger.d("[$label] client disconnected before handshake")
            return null
        }
        return ClientInit(firstByte + rest, stream, label)
    }

    // ------------------------------------------------------------ client worker

    private fun handleClient(socket: Socket, secret: ByteArray) {
        Stats.connectionsTotal.incrementAndGet()
        var label = "?"
        var stream: SocketStream? = null
        var counted = false

        try {
            label = "${socket.inetAddress?.hostAddress}:${socket.port}"
            val fromThisDevice = isFromThisDevice(socket)
            Tls.applySocketOpts(socket, config.bufferSize)
            socket.soTimeout = HANDSHAKE_READ_TIMEOUT_MS
            val s = SocketStream(socket, 32 * 1024)
            stream = s

            val init = readClientInit(s, secret, label, config.fakeTlsDomain) ?: return
            label = init.label
            val clientStream = init.stream

            val result = Obfuscated.tryHandshake(init.handshake, secret)
            if (result == null) {
                Stats.connectionsBad.incrementAndGet()
                Logger.w("[$label] bad handshake (wrong secret or proto)")
                drain(clientStream)
                return
            }

            // The obfuscated handshake is done; long-lived sessions must not
            // time out on idle, so drop the read deadline.
            clientStream.setReadTimeout(0)

            if (!admitted(fromThisDevice)) {
                Logger.d("[$label] turned away, the proxy stays in standby")
                return
            }
            owner.onActivity(fromThisDevice)
            Stats.connectionsActive.incrementAndGet()
            counted = true

            var dc = result.dcId
            val isMedia = result.isMedia
            val protoTag = result.protoTag

            val isTestDc = config.forceTestDc || dc >= 10000
            if (dc >= 10000) {
                Logger.i("[$label] test DC$dc -> DC${dc - 10000}")
                dc -= 10000
            }

            val protoInt = Obfuscated.protoInt(protoTag)

            val dcIdx = if (isMedia) -dc else dc
            Logger.d(
                "[$label] handshake ok: DC$dc${if (isMedia) " media" else ""} " +
                    "proto=0x%08X".format(protoInt)
            )

            val relayInit = Obfuscated.generateRelayInit(protoTag, dcIdx)
            val ctx = Obfuscated.buildCryptoCtx(result.decPrekeyAndIv, secret, relayInit)

            router.serve(
                clientStream, label, dc, isTestDc, isMedia, relayInit, ctx, protoInt,
                remote = !fromThisDevice,
            )
        } catch (e: SocketTimeoutException) {
            Logger.d("[$label] timeout during handshake")
        } catch (e: InterruptedException) {
            // The proxy is stopping (workers are interrupted), not an error.
            Logger.d("[$label] interrupted by shutdown")
        } catch (e: IOException) {
            // Clients come and go as they like.
            Logger.d("[$label] client disconnected ($e)")
        } catch (e: Throwable) {
            Logger.e("[$label] unexpected: $e", e)
        } finally {
            if (counted) Stats.connectionsActive.decrementAndGet()
            runCatching { stream?.close() }
            drop(socket)
        }
    }

    /**
     * In standby the first client with the right secret wakes the proxy, if the
     * owner agrees. One that may not do so waits: for the owner to change its
     * mind, or for somebody else to wake the proxy.
     */
    private fun admitted(fromThisDevice: Boolean): Boolean {
        val deadline = System.nanoTime() + holdMs * 1_000_000
        var pause = ASK_AGAIN_MS
        var arrival = true
        while (mode == Mode.STANDBY) {
            if (owner.admit(fromThisDevice, arrival)) return resume()
            arrival = false
            val left = (deadline - System.nanoTime()) / 1_000_000
            if (left <= 0) return false
            synchronized(standbyOver) {
                if (mode == Mode.STANDBY) standbyOver.wait(minOf(pause, left))
            }
            pause = minOf(pause * 3 / 2, ASK_AGAIN_MAX_MS)
        }
        return mode == Mode.ACTIVE
    }

    /** Also true when Telegram on this phone uses the phone's own address in the local network. */
    private fun isFromThisDevice(socket: Socket): Boolean {
        val from = socket.inetAddress ?: return true
        return from.isLoopbackAddress || from == socket.localAddress
    }

    private fun daemonThreads(name: String) = java.util.concurrent.ThreadFactory { r ->
        Thread(r, name).apply { isDaemon = true }
    }

    /** Mirrors the Python "read until the client gives up" path on bad secrets. */
    private fun drain(stream: DataStream) {
        val buf = ByteArray(4096)
        runCatching {
            stream.setReadTimeout(5_000)
            while (stream.read(buf, 0, buf.size) > 0) { /* discard */ }
        }
    }
}
