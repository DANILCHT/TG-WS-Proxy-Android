package com.flowseal.tgwsproxy.core

import android.annotation.SuppressLint
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import com.flowseal.tgwsproxy.net.Dns
import com.flowseal.tgwsproxy.net.UpstreamSocket
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Keeps the proxy's own upstream sockets outside an active VPN tunnel.
 *
 * Telegram reaches this proxy over loopback, which a VPN never captures, so
 * binding the *upstream* sockets to the underlying network is what actually
 * keeps Telegram's traffic out of the tunnel while the proxy runs. Nothing is
 * bound when no VPN is up, so the default behaviour is unchanged.
 *
 * DNS is resolved on the same network, otherwise the VPN's resolver would still
 * see (and possibly block) the lookups.
 */
object NetworkBinder {

    private const val CACHE_TTL_MS = 3_000L

    /** Callbacks come in bursts; look at the result once they have settled. */
    private const val SETTLE_MS = 800L

    /** Addresses tried per connect, and the least time each of them gets. */
    private const val MAX_ADDRESSES = 3
    private const val MIN_SLICE_MS = 1_500L

    @Volatile
    private var appContext: Context? = null

    @Volatile
    var enabled: Boolean = false
        private set

    /** Cleared when the system refuses to bind, as a lockdown VPN does. */
    @Volatile
    private var bindingUsable = true

    /** Until when the tunnel is used after all, see [pauseBypass]. */
    @Volatile
    private var pausedUntil = 0L

    private class Choice(val network: Network?, val at: Long)

    @Volatile
    private var choice: Choice? = null

    fun init(context: Context) {
        appContext = context.applicationContext
    }

    fun configure(bypassVpn: Boolean) {
        enabled = bypassVpn
        forget()
    }

    private fun forget() {
        bindingUsable = true
        pausedUntil = 0L
        choice = null
    }

    /** Short status line for the startup banner. */
    fun describe(): String {
        if (!enabled) return "off"
        val ctx = appContext ?: return "unavailable"
        val cm = connectivity(ctx) ?: return "unavailable"
        if (!vpnActive(cm)) return "armed (no VPN active)"
        if (System.currentTimeMillis() < pausedUntil) return "paused, using the VPN"
        val net = pick() ?: return "no non-VPN network found"
        val caps = cm.getNetworkCapabilities(net)
        return "bypassing VPN via ${transportName(caps)}"
    }

    /** True while upstream sockets really are being kept out of a VPN. */
    fun bypassing(): Boolean = pick() != null

    /**
     * Nothing works outside the tunnel: use it for a while. The point of the
     * bypass is a faster Telegram, not one that is cut off.
     */
    fun pauseBypass(ms: Long) {
        pausedUntil = System.currentTimeMillis() + ms
        choice = null
        Dns.clear()
    }

    /** Active transport: "wifi", "cellular", "ethernet", "vpn" or "unknown". */
    fun activeTransport(): String {
        val ctx = appContext ?: return "unknown"
        val cm = connectivity(ctx) ?: return "unknown"
        if (Build.VERSION.SDK_INT >= 23) {
            val net = activeNetwork(cm) ?: return "unknown"
            val caps = cm.getNetworkCapabilities(net) ?: return "unknown"
            return transportId(caps, vpnFirst = true)
        }
        @Suppress("DEPRECATION")
        val info = runCatching { cm.activeNetworkInfo }.getOrNull() ?: return "unknown"
        if (!info.isConnected) return "unknown"
        @Suppress("DEPRECATION")
        return when (info.type) {
            ConnectivityManager.TYPE_WIFI -> "wifi"
            ConnectivityManager.TYPE_MOBILE -> "cellular"
            ConnectivityManager.TYPE_ETHERNET -> "ethernet"
            ConnectivityManager.TYPE_VPN -> "vpn"
            else -> "unknown"
        }
    }

    private fun transportId(caps: NetworkCapabilities, vpnFirst: Boolean = false): String = when {
        vpnFirst && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "vpn"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
        else -> "unknown"
    }

    fun isCellular(): Boolean = activeTransport() == "cellular"

    /** False only when the system says there is no network. */
    fun online(): Boolean {
        val cm = connectivity(appContext ?: return true) ?: return true
        return signature(cm) != null
    }

    /** Identifies the current network, null when there is none or it is unknown. */
    fun current(): String? = appContext?.let { connectivity(it) }?.let { signature(it) }

    /** Waits up to [ms] for a network; [giveUp] is asked every half a second. */
    fun awaitOnline(ms: Long, giveUp: () -> Boolean = { false }): Boolean {
        val deadline = System.nanoTime() + ms * 1_000_000
        while (!online()) {
            if (System.nanoTime() >= deadline || giveUp()) return false
            Thread.sleep(500)
        }
        return true
    }

    private class VpnState(val up: Boolean, val at: Long)

    @Volatile
    private var vpnState: VpnState? = null

    /**
     * True when upstream sockets end up inside an active VPN tunnel (bypass
     * off, or refused by a lockdown VPN). Packet splitting is pointless there,
     * and VPN clients that sniff the first packet to route by name break on it.
     */
    fun insideVpn(): Boolean = runCatching {
        val ctx = appContext ?: return false
        val now = System.currentTimeMillis()
        val known = vpnState
        val up = if (known != null && now - known.at in 0 until CACHE_TTL_MS) {
            known.up
        } else {
            val cm = connectivity(ctx) ?: return false
            vpnActive(cm).also { vpnState = VpnState(it, now) }
        }
        up && pick() == null
    }.getOrDefault(false)

    /** The system does not let this app choose a network. */
    private class BindRefused(cause: Exception) : IOException("binding refused: $cause", cause)

    /**
     * Connects a socket from [factory], binding it to a non-VPN network when
     * one is needed. Falls back to an unbound socket if binding turns out to be
     * blocked, so a lockdown VPN cannot take the proxy down entirely.
     */
    @Throws(Exception::class)
    fun connect(
        host: String,
        port: Int,
        timeoutMs: Int,
        factory: () -> Socket,
    ): Socket {
        val net = pick() ?: return connectVia(null, host, port, timeoutMs, factory)
        return try {
            connectVia(net, host, port, timeoutMs, factory)
        } catch (e: BindRefused) {
            if (bindingUsable) {
                bindingUsable = false
                choice = null
                Dns.clear()
                Logger.w("VPN bypass is off until the network changes: the system refused it (${e.cause})")
            }
            connectVia(null, host, port, timeoutMs, factory)
        }
    }

    /** Tries the addresses of [host] one after another within [timeoutMs]. */
    private fun connectVia(
        net: Network?,
        host: String,
        port: Int,
        timeoutMs: Int,
        factory: () -> Socket,
    ): Socket {
        val addresses = resolve(net, host).take(MAX_ADDRESSES)
        val deadline = System.nanoTime() + timeoutMs * 1_000_000L
        var failure: Exception? = null
        for ((i, address) in addresses.withIndex()) {
            val left = (deadline - System.nanoTime()) / 1_000_000
            if (left <= 0) break
            // Leave something for the next address, unless there is none.
            val slice = if (i == addresses.lastIndex) left else maxOf(left * 3 / 5, minOf(left, MIN_SLICE_MS))
            val socket = factory()
            try {
                if (net != null) bind(net, socket)
                try {
                    socket.connect(InetSocketAddress(address, port), slice.toInt())
                } catch (e: IOException) {
                    throw if (net != null && isPermissionProblem(e)) BindRefused(e) else e
                }
                if (socket is UpstreamSocket) socket.network = net ?: activeNetwork()
                return socket
            } catch (e: Exception) {
                runCatching { socket.close() }
                if (e is BindRefused) throw e
                if (addresses.size > 1) Dns.demote(host, address)
                failure = e
            }
        }
        throw failure ?: SocketTimeoutException("connect to $host:$port timed out")
    }

    private fun bind(net: Network, socket: Socket) {
        try {
            net.bindSocket(socket)
        } catch (e: IOException) {
            throw BindRefused(e)
        }
    }

    private fun isPermissionProblem(e: Throwable): Boolean {
        var c: Throwable? = e
        while (c != null) {
            val m = c.message.orEmpty()
            if ("EPERM" in m || "EACCES" in m || "Permission denied" in m || "not permitted" in m) return true
            c = c.cause
        }
        return false
    }

    /** Cached lookup with a DoH fallback, on [net] when given. */
    private fun resolve(net: Network?, host: String): List<InetAddress> {
        if (ProxyConfig.isIpv4(host)) return listOf(InetAddress.getByName(host))
        return Dns.resolve(host) { h -> net?.getAllByName(h) ?: InetAddress.getAllByName(h) }
    }

    // ---------------------------------------------------------- network watch

    /** What a network change means for the connections that are open. */
    class Change(
        /** False while there is no network at all. */
        val online: Boolean,
        /** Tells whether a network still exists; connections over one that does not are dead. */
        val exists: (Network) -> Boolean,
    )

    @Volatile
    private var callback: ConnectivityManager.NetworkCallback? = null

    @Volatile
    private var lastSignature: String? = null

    private val watchHandler by lazy {
        Handler(HandlerThread("net-watch").apply { start() }.looper)
    }

    /**
     * Calls [onChange] (debounced, off the main thread) whenever the default
     * network changes, e.g. Wi-Fi <-> mobile data or a VPN going up/down.
     * Sockets and cooldowns tied to the old network are useless after that.
     */
    @SuppressLint("MissingPermission")
    fun watch(onChange: (Change) -> Unit) {
        unwatch()
        val ctx = appContext ?: return
        val cm = connectivity(ctx) ?: return
        lastSignature = signature(cm)
        val cb = object : ConnectivityManager.NetworkCallback() {
            private val scheduled = AtomicBoolean()

            // Not restarted by every event: signal strength alone can change
            // often enough to put the reaction off forever.
            private fun poke() {
                if (scheduled.compareAndSet(false, true)) watchHandler.postDelayed(::look, SETTLE_MS)
            }

            private fun look() {
                scheduled.set(false)
                if (callback !== this) return
                val sig = signature(cm)
                if (sig == lastSignature) return
                Logger.i("Network changed: ${lastSignature ?: "none"} -> ${sig ?: "none"}")
                lastSignature = sig
                forget()
                vpnState = null
                val change = Change(online = sig != null) { net ->
                    allNetworks(cm).any { it == net } && cm.getNetworkCapabilities(net) != null
                }
                runCatching { onChange(change) }
                    .onFailure { Logger.w("Network change handler failed: $it") }
            }

            override fun onAvailable(network: Network) = poke()
            override fun onLost(network: Network) = poke()
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = poke()
        }
        val request = android.net.NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        callback = cb
        runCatching { cm.registerNetworkCallback(request, cb) }.onFailure {
            callback = null
            Logger.d("Network watch unavailable: $it")
        }
    }

    fun unwatch() {
        val cb = callback ?: return
        callback = null
        val ctx = appContext ?: return
        runCatching { connectivity(ctx)?.unregisterNetworkCallback(cb) }
    }

    /** Identity of the current default route: network handle + transport; null when offline. */
    @SuppressLint("MissingPermission")
    private fun signature(cm: ConnectivityManager): String? {
        if (Build.VERSION.SDK_INT >= 23) {
            val net = activeNetwork(cm) ?: return null
            val caps = cm.getNetworkCapabilities(net)
            val vpn = if (vpnActive(cm)) "+vpn" else ""
            return "$net/${caps?.let { transportId(it, vpnFirst = true) } ?: "?"}$vpn"
        }
        // Not the subtype: LTE <-> 3G keeps the connections alive.
        @Suppress("DEPRECATION")
        val info = runCatching { cm.activeNetworkInfo }.getOrNull() ?: return null
        @Suppress("DEPRECATION")
        return if (info.isConnected) "type ${info.type}" else null
    }

    private fun activeNetwork(): Network? = appContext?.let { connectivity(it) }?.let { activeNetwork(it) }

    @SuppressLint("MissingPermission")
    private fun activeNetwork(cm: ConnectivityManager): Network? =
        if (Build.VERSION.SDK_INT >= 23) runCatching { cm.activeNetwork }.getOrNull() else null

    private fun pick(): Network? {
        if (!enabled || !bindingUsable) return null
        val ctx = appContext ?: return null
        val now = System.currentTimeMillis()
        if (now < pausedUntil) return null
        choice?.let { if (now - it.at in 0 until CACHE_TTL_MS) return it.network }

        val cm = connectivity(ctx) ?: return null
        // Only step outside the default network when there is a tunnel to avoid.
        val chosen = if (vpnActive(cm)) selectNonVpn(cm) else null
        choice = Choice(chosen, now)
        return chosen
    }

    private fun connectivity(ctx: Context): ConnectivityManager? =
        ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager

    @Suppress("DEPRECATION")
    @SuppressLint("MissingPermission")
    private fun allNetworks(cm: ConnectivityManager): Array<Network> =
        runCatching { cm.allNetworks }.getOrDefault(emptyArray())

    private fun vpnActive(cm: ConnectivityManager): Boolean = allNetworks(cm).any { n ->
        cm.getNetworkCapabilities(n)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    }

    private fun selectNonVpn(cm: ConnectivityManager): Network? {
        var best: Network? = null
        var bestScore = -1
        for (net in allNetworks(cm)) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            val score = score(caps)
            if (score > bestScore) {
                best = net
                bestScore = score
            }
        }
        return best
    }

    private fun score(caps: NetworkCapabilities): Int {
        var s = 0
        if (Build.VERSION.SDK_INT >= 23 &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        ) {
            s += 4
        }
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) s += 2
        else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) s += 1
        return s
    }

    private fun transportName(caps: NetworkCapabilities?): String = when {
        caps == null -> "unknown"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "mobile data"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
        else -> "unknown transport"
    }
}
