package com.flowseal.tgwsproxy.core

import com.flowseal.tgwsproxy.net.RawWebSocket
import com.flowseal.tgwsproxy.net.WsHandshakeError
import java.net.SocketException
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService

/**
 * Port of proxy/pool.py — pre-warmed upstream WS connections so a new Telegram
 * connection does not pay for a TLS handshake.
 *
 * The Python version uses asyncio tasks; here refills run on a shared executor
 * and expiry is checked lazily on get() plus by a periodic sweeper started by
 * [ProxyEngine]. Unlike the desktop version it goes quiet when Telegram does:
 * keeping 16 TLS connections fresh around the clock costs a phone tens of
 * megabytes a day and keeps its radio awake.
 */
class WsPool(private val executor: ExecutorService) {

    companion object {
        const val WS_POOL_MAX_AGE_MS = 120_000L

        // Mirrors upstream REFILL_BACKOFF_INITIAL = 1.0: a failed refill is
        // retried almost immediately, then backs off exponentially.
        const val REFILL_BACKOFF_INITIAL_MS = 1_000L

        /** Upstream waits up to an hour; a phone is back online much sooner than that. */
        const val REFILL_BACKOFF_MAX_MS = 5 * 60_000L

        /** Buckets nobody asked for during this time are left to run dry. */
        const val DEMAND_TTL_MS = 4 * 60_000L
    }

    private data class Key(val dc: Int, val isMedia: Boolean) {
        override fun toString() = "DC$dc${if (isMedia) "m" else ""}"
    }

    private val idle = IdleSockets<Key, RawWebSocket>(WS_POOL_MAX_AGE_MS, executor) { it }

    // Collections.newSetFromMap instead of ConcurrentHashMap.newKeySet: the
    // latter's KeySetView methods are only desugared from API 24.
    private val refilling: MutableSet<Key> =
        java.util.Collections.newSetFromMap(ConcurrentHashMap<Key, Boolean>())
    private val refillFailures = ConcurrentHashMap<Key, Int>()
    private val refillAfter = ConcurrentHashMap<Key, Long>()

    /** When a connection was last asked for. */
    private val demand = ConcurrentHashMap<Key, Long>()

    /** Upstream 1.12.0 starts with the real SNI and remembers whichever worked. */
    @Volatile
    var tryFrontingFirst: Boolean = false
        private set

    @Volatile
    private var config: ProxyConfig = ProxyConfig()

    @Volatile
    private var stopped = false

    fun configure(cfg: ProxyConfig) {
        config = cfg
        // Fronting-first skips the plain attempt that a filtering network would
        // just time out on, saving several seconds per connection.
        if (cfg.frontingFirst) tryFrontingFirst = true
    }

    fun get(
        dc: Int,
        isMedia: Boolean,
        targetIp: String,
        domains: List<String>,
    ): RawWebSocket? {
        val key = Key(dc, isMedia)
        demand[key] = System.currentTimeMillis()
        val hit = idle.take(key)
        if (hit != null) {
            Stats.poolHits.incrementAndGet()
            Logger.d("WS pool hit $key (age=${hit.ageMs / 1000.0}s, left=${hit.left})")
            reportSuccess(dc, isMedia)
        } else {
            Stats.poolMisses.incrementAndGet()
        }
        scheduleRefill(key, targetIp, domains)
        return hit?.value
    }

    /** See [IdleSockets.ticket]; for [offer]. */
    fun ticket(): Int = idle.ticket()

    /**
     * Takes an extra, already-open connection (a loser of the route race) when
     * the bucket has room. Returns false when the caller should close it.
     */
    fun offer(dc: Int, isMedia: Boolean, ws: RawWebSocket, ticket: Int): Boolean {
        val key = Key(dc, isMedia)
        if (stopped || !idle.put(key, ws, ticket, config.poolSize)) return false
        Logger.d("WS pool adopted spare connection $key")
        return true
    }

    fun reportSuccess(dc: Int, isMedia: Boolean) {
        val key = Key(dc, isMedia)
        refillFailures.remove(key)
        refillAfter.remove(key)
    }

    private fun scheduleRefill(key: Key, targetIp: String, domains: List<String>) {
        if (stopped || config.poolSize <= 0) return
        if (System.currentTimeMillis() < (refillAfter[key] ?: 0L)) return
        if (!refilling.add(key)) return
        runCatching {
            executor.execute { refill(key, targetIp, domains) }
        }.onFailure { refilling.remove(key) }
    }

    private fun refill(key: Key, targetIp: String, domains: List<String>) {
        try {
            val ticket = idle.ticket()
            val needed = config.poolSize - idle.size(key)
            if (stopped || needed <= 0) return

            var connected = 0
            for (i in 0 until needed) {
                if (stopped || idle.ticket() != ticket) return
                val ws = connectOne(targetIp, domains) ?: break
                if (stopped || !idle.put(key, ws, ticket, config.poolSize)) {
                    ws.abort()
                    return
                }
                connected++
            }

            if (connected > 0) {
                reportSuccess(key.dc, key.isMedia)
                Logger.d("WS pool refilled $key: ${idle.size(key)} ready")
            } else if (idle.ticket() == ticket) {
                val failures = (refillFailures[key] ?: 0) + 1
                refillFailures[key] = failures
                val delay = minOf(
                    REFILL_BACKOFF_INITIAL_MS shl minOf(failures - 1, 12),
                    REFILL_BACKOFF_MAX_MS,
                )
                refillAfter[key] = System.currentTimeMillis() + delay
                Logger.i("WS pool refill failed for $key, retry in ${delay / 1000}s")
            }
        } finally {
            refilling.remove(key)
        }
    }

    private fun connectOne(targetIp: String, domains: List<String>): RawWebSocket? {
        for (domain in domains) {
            if (tryFrontingFirst) {
                val fronted = connectFronted(targetIp, domain)
                if (fronted != null) return fronted
            }
            try {
                val ws = RawWebSocket.connect(
                    host = targetIp, domain = domain, timeoutMs = 8_000,
                    bufferSize = config.bufferSize, connectTimeoutMs = 5_000,
                )
                tryFrontingFirst = false
                return ws
            } catch (e: SocketTimeoutException) {
                if (tryFrontingFirst) return null
                return connectFronted(targetIp, domain)
            } catch (e: SocketException) {
                // Connection reset mid-handshake: same treatment as a timeout,
                // mirrors upstream catching ConnectionResetError next to TimeoutError.
                if (tryFrontingFirst) return null
                return connectFronted(targetIp, domain)
            } catch (e: WsHandshakeError) {
                if (e.isRedirect) continue
                return null
            } catch (e: Exception) {
                return null
            }
        }
        return null
    }

    private fun connectFronted(targetIp: String, domain: String): RawWebSocket? {
        val ws = try {
            RawWebSocket.connect(
                host = targetIp, domain = domain, timeoutMs = 7_000,
                sni = config.frontingSni.ifBlank { ProxyConfig.DEFAULT_FRONTING_SNI },
                bufferSize = config.bufferSize, connectTimeoutMs = 5_000,
            )
        } catch (e: Exception) {
            return null
        }
        Stats.connectionsFronting.incrementAndGet()
        tryFrontingFirst = true
        return ws
    }

    /** Drops expired sockets and tops up the buckets that are in use. */
    fun sweep() {
        if (stopped) return
        for ((key, count) in idle.expire()) {
            Logger.d("WS pool rotated $key: $count stale, ${idle.size(key)} ready")
        }
        val now = System.currentTimeMillis()
        for ((key, at) in demand) {
            if (now - at !in 0..DEMAND_TTL_MS) {
                demand.remove(key, at)
                continue
            }
            if (idle.size(key) >= config.poolSize) continue
            val targetIp = config.dcRedirects[key.dc] ?: continue
            scheduleRefill(key, targetIp, Const.wsDomains(key.dc, key.isMedia))
        }
    }

    fun warmup() {
        stopped = false
        val now = System.currentTimeMillis()
        for ((dc, targetIp) in config.dcRedirects) {
            for (isMedia in listOf(false, true)) {
                val key = Key(dc, isMedia)
                demand[key] = now
                scheduleRefill(key, targetIp, Const.wsDomains(dc, isMedia))
            }
        }
        Logger.i("WS pool warmup started for ${config.dcRedirects.size} DC(s)")
    }

    /** The connections of this bucket turned out to be useless: everything opened so far goes. */
    fun discard(dc: Int, isMedia: Boolean) {
        val key = Key(dc, isMedia)
        demand.remove(key)
        idle.clear(key)
    }

    /**
     * Drops idle sockets and refill backoff but keeps the pool running; used
     * after a network change, when every open socket belongs to the old network.
     */
    fun flush() {
        idle.flush()
        refillFailures.clear()
        refillAfter.clear()
        // Learned per network; configure() re-applies fronting-first if set.
        tryFrontingFirst = false
    }

    /** Closes everything and opens nothing more until [warmup]. */
    fun reset() {
        stopped = true
        // flush() also drops the fronting preference: upstream 1.12.0 starts
        // with try_fronting_first = False, configure() turns it on when
        // fronting-first is set (or forced on mobile data).
        flush()
        demand.clear()
    }
}
