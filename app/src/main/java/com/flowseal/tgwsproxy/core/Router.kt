package com.flowseal.tgwsproxy.core

import com.flowseal.tgwsproxy.net.DataStream
import com.flowseal.tgwsproxy.net.RawWebSocket
import com.flowseal.tgwsproxy.net.SocketStream
import com.flowseal.tgwsproxy.net.Tls
import com.flowseal.tgwsproxy.net.WsHandshakeError
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executor
import java.util.concurrent.FutureTask
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit

/** The ways an MTProto connection can reach Telegram. */
enum class Route(val tag: String) {
    POOL("pool"),
    DIRECT("ws"),
    FRONTED("front"),
    RELAY("relay"),
    CF("cf"),
    TCP("tcp");

    /** A pooled connection is a direct one that was opened in advance. */
    val underlying: Route get() = if (this == POOL) DIRECT else this
}

/** An open upstream connection, ready to receive the relay init. */
class Upstream(
    val route: Route,
    val detail: String,
    val link: Link? = null,
    val useSplitter: Boolean = false,
    val onWin: () -> Unit = {},
    /** Offers a losing connection to a pool; true if it was taken. */
    private val recycle: (() -> Boolean)? = null,
    /** WebSocket keepalive interval for the session, 0 = none. */
    val keepaliveMs: Long = 0L,
    /** What kind of server this is, see [Sessions.Session]. */
    val peer: String = route.tag,
    /** Tells apart the ways to Telegram within a route, e.g. two relays. */
    val path: String = route.underlying.tag,
    /** Called when Telegram's first answer arrives. */
    val onAnswer: () -> Unit = {},
    /** Called instead when a test shows that none comes, see [Router]. */
    val onSilence: () -> Unit = {},
    /** Called with the finished session, for route-specific bookkeeping. */
    val onEnd: (Bridge.Session) -> Unit = {},
) {
    fun discard() {
        if (runCatching { recycle?.invoke() == true }.getOrDefault(false)) return
        close()
    }

    fun close() {
        runCatching { link?.abort() }
    }
}

class Attempt(
    val route: Route,
    val detail: String,
    /** Start offset from the beginning of the race, ms. */
    val delayMs: Long,
    val run: () -> Upstream,
)

/**
 * Happy-eyeballs for upstream routes.
 *
 * The Python version walks direct WS -> worker -> CF -> TCP one after another,
 * each with a 5–10 s timeout, so on a filtered network a single new Telegram
 * connection could take tens of seconds. Here the attempts are staggered: the
 * next one starts after a short delay or as soon as the previous one fails,
 * whichever comes first, and the first to open wins. Late winners are handed
 * back through [Upstream.discard] (pooled when possible).
 */
object Racer {

    fun race(
        attempts: List<Attempt>,
        executor: Executor,
        deadlineMs: Long,
        onFailure: (Attempt, Throwable) -> Unit = { _, _ -> },
    ): Upstream? {
        if (attempts.isEmpty()) return null
        val results = LinkedBlockingQueue<Pair<Attempt, Result<Upstream>>>()
        val lock = Any()
        var done = false // guarded by lock
        val start = System.nanoTime()
        var next = 0
        var running = 0

        fun launch() {
            val a = attempts[next++]
            running++
            try {
                executor.execute {
                    val r = try {
                        Result.success(a.run())
                    } catch (t: Throwable) {
                        Result.failure(t)
                    }
                    val orphan = synchronized(lock) {
                        if (done) true else {
                            results.put(a to r)
                            false
                        }
                    }
                    if (orphan) r.getOrNull()?.discard()
                }
            } catch (e: RejectedExecutionException) {
                running--
                onFailure(a, e)
            }
        }

        try {
            while (true) {
                val elapsed = (System.nanoTime() - start) / 1_000_000
                while (next < attempts.size && attempts[next].delayMs <= elapsed) launch()
                if (running == 0) {
                    if (next < attempts.size) {
                        launch()
                        continue
                    }
                    return null
                }
                if (elapsed >= deadlineMs) return null

                val nextDue = if (next < attempts.size) attempts[next].delayMs - elapsed else Long.MAX_VALUE
                val wait = minOf(nextDue, deadlineMs - elapsed).coerceAtLeast(1)
                val (attempt, result) = results.poll(wait, TimeUnit.MILLISECONDS) ?: continue
                running--
                val up = result.getOrNull()
                if (up != null) return up
                onFailure(attempt, result.exceptionOrNull() ?: IllegalStateException("no result"))
                // A failure pulls the next attempt forward instead of waiting out its delay.
                if (next < attempts.size) launch()
            }
        } finally {
            synchronized(lock) { done = true }
            while (true) {
                val (_, r) = results.poll() ?: break
                r.getOrNull()?.discard()
            }
        }
    }
}

/**
 * Pure ordering policy, separate from the I/O so it can be unit-tested.
 */
object RoutePlanner {

    class Input(
        val hasDirect: Boolean,
        val frontingFirst: Boolean,
        val relayCount: Int,
        val relayFirst: Boolean,
        val cfCount: Int,
        val hasTcp: Boolean,
        /** Route that worked last time for this DC (fresh entries only). */
        val preferred: Route? = null,
        /** Routes that recently failed or carried nothing; tried last, in this order. */
        val demoted: Set<Route> = emptySet(),
    )

    class Planned(val route: Route, val index: Int, val delayMs: Long)

    const val MAX_PER_ROUTE = 3

    /** CF attempts are (domain, transport) pairs: up to 3 domains x TLS/HTTP. */
    const val MAX_CF_ATTEMPTS = 6

    /** Head start of the first attempt when nothing is known about the network. */
    const val HEAD_START_MS = 700L

    /** Head start of a route that is known to work on this network. */
    const val PREFERRED_HEAD_START_MS = 1_500L

    const val STEP_MS = 400L
    const val SAME_ROUTE_STEP_MS = 250L

    /** Plain TCP "connects" even where the DC is black-holed, so it goes last. */
    const val TCP_EXTRA_DELAY_MS = 2_500L

    fun plan(p: Input): List<Planned> {
        val direct = ArrayList<Route>()
        if (p.hasDirect) {
            if (p.frontingFirst) direct += listOf(Route.FRONTED, Route.DIRECT)
            else direct += listOf(Route.DIRECT, Route.FRONTED)
        }
        val relay = List(minOf(p.relayCount, MAX_PER_ROUTE)) { Route.RELAY }
        val cf = List(minOf(p.cfCount, MAX_CF_ATTEMPTS)) { Route.CF }
        val tcp = if (p.hasTcp) listOf(Route.TCP) else emptyList()

        val groups = ArrayList<MutableList<Route>>()
        if (p.relayFirst) groups += listOf(relay.toMutableList(), direct, cf.toMutableList())
        else groups += listOf(direct, relay.toMutableList(), cf.toMutableList())

        val preferred = p.preferred?.underlying
        if (preferred != null && preferred !in p.demoted) {
            val g = groups.firstOrNull { preferred in it }
            if (g != null) {
                groups.remove(g)
                g.remove(preferred)
                g.add(0, preferred)
                groups.add(0, g)
            }
        }

        // Demoted routes move behind the rest, the one most likely to have recovered first.
        val flat = groups.flatten()
        val ordered = flat.filter { it !in p.demoted } + p.demoted.flatMap { d -> flat.filter { it == d } }

        val out = ArrayList<Planned>()
        val seen = HashMap<Route, Int>()
        var t = 0L
        for ((i, r) in ordered.withIndex()) {
            if (i > 0) {
                val prev = ordered[i - 1]
                t += when {
                    i == 1 -> if (preferred != null && ordered[0] == preferred) PREFERRED_HEAD_START_MS else HEAD_START_MS
                    r == prev && (r == Route.RELAY || r == Route.CF) -> SAME_ROUTE_STEP_MS
                    else -> STEP_MS
                }
            }
            val idx = seen.getOrElse(r) { 0 }
            seen[r] = idx + 1
            out.add(Planned(r, idx, t))
        }
        if (tcp.isNotEmpty()) {
            val tcpDelay = if (out.isEmpty()) 0L else t + TCP_EXTRA_DELAY_MS
            out.add(Planned(Route.TCP, 0, tcpDelay))
        }
        return out
    }
}

/**
 * Picks and opens the upstream for one client connection, then relays it.
 * Owns the per-DC cooldowns that ProxyEngine used to keep, plus a memory of
 * which route worked, so the next connection goes there first.
 */
class Router(
    private val config: ProxyConfig,
    private val wsPool: WsPool,
    private val relayPool: RelayPool,
    private val executor: Executor,
    private val sessions: Sessions,
) {

    companion object {
        /**
         * After a connect timeout. Upstream waits for an hour: after a single
         * lost packet that meant an hour of slower detours and a high ping. A few
         * minutes are enough not to hammer an address that is really blocked.
         */
        private const val IP_FAIL_COOLDOWN_MS = 3 * 60_000L
        private const val DC_FAIL_COOLDOWN_MS = 60_000L
        private const val WS_BLACKLIST_COOLDOWN_MS = 600_000L
        private const val RACE_DEADLINE_MS = 25_000L
        private const val CONNECT_TIMEOUT_MS = 5_000
        private const val HANDSHAKE_TIMEOUT_MS = 7_000

        /** Connections opened for one client when the first ones die before they carry anything. */
        private const val MAX_TRIES = 3

        /** How long a client is kept waiting for a network to appear. */
        private const val OFFLINE_WAIT_MS = 10_000L

        /** A client that waited this long for an answer and left has given up on the route. */
        private const val GAVE_UP_MS = 4_000L

        /** How long the VPN is used after nothing worked outside of it. */
        private const val BYPASS_PAUSE_MS = 5 * 60_000L

        /** A session with this many bytes down proves that its route is not being cut off. */
        private const val PROOF_BYTES = 64L * 1024

        /** Cloudflare has many domains and two transports, see [CfModes]: one silent session proves little. */
        private const val CF_TOLERATED = 2

        /** First check whether the direct route is back, doubling up to the maximum. */
        private const val RECOVERY_CHECK_MS = 15_000L
        private const val RECOVERY_CHECK_MAX_MS = 3 * 60_000L

        /** A DC nobody has asked for during this time is left alone. */
        private const val RECENT_MS = 10 * 60_000L

        /** See [scout]: how long it may take, how long an answer has, and how long the result is good for. */
        private const val SCOUT_DEADLINE_MS = 8_000L
        private const val SCOUT_ANSWER_MS = 5_000
        private const val SCOUT_PAUSE_MS = 15_000L

        /**
         * Keepalive for sessions through Cloudflare and relays: Cloudflare
         * closes a WebSocket after 100 s without traffic, mobile NATs sooner.
         */
        const val KEEPALIVE_MS = 40_000L

        /** CF domains looked at per race; failed (domain, mode) pairs are skipped. */
        private const val CF_DOMAINS_SCANNED = 8

        /** Upstream bridge.py TCP fallback backoff: 30 s doubling, there up to an hour. */
        private const val TCP_BACKOFF_INITIAL_MS = 30_000L
        private const val TCP_BACKOFF_MAX_MS = 10 * 60_000L
    }

    private class AllRedirects(val dc: Int) : Exception("all WS domains redirected")

    private val wsBlacklistUntil = ConcurrentHashMap<String, Long>()
    private val dcFailUntil = ConcurrentHashMap<String, Long>()
    private val ipFailUntil = ConcurrentHashMap<String, Long>()
    private val memory = RouteMemory()
    private val recent = ConcurrentHashMap<String, Recent>()
    private val scouting = HashMap<String, Scouting>() // guarded by itself
    private val tcpFailures = ConcurrentHashMap<String, Int>()
    private val tcpRetryAfter = ConcurrentHashMap<String, Long>()

    /** Forget everything learned about the network (e.g. it just changed). */
    fun reset() {
        wsBlacklistUntil.clear()
        dcFailUntil.clear()
        ipFailUntil.clear()
        memory.reset()
        recent.clear()
        synchronized(scouting) { scouting.clear() }
        tcpFailures.clear()
        tcpRetryAfter.clear()
    }

    fun blacklistSummary(now: Long): String {
        val active = wsBlacklistUntil.entries.filter { it.value > now }.sortedBy { it.key }
        return if (active.isEmpty()) "none" else active.joinToString(", ") { "DC${it.key}" }
    }

    fun routeSummary(): String = memory.summary()

    /** What one client connection wants. */
    private inner class Request(
        val label: String,
        val dc: Int,
        val isTestDc: Boolean,
        val isMedia: Boolean,
    ) {
        val dcKey = "$dc${if (isTestDc) "t" else ""}${if (isMedia) "m" else ""}"
        val name = "DC$dc${if (isMedia) " media" else ""}"
        val target: String? = config.dcRedirects[dc]
        val fallbackDst: String? = (if (isTestDc) Const.DC_TEST_IPS else Const.DC_DEFAULT_IPS)[dc]
        val endpoints: List<RelayEndpoint> = if (fallbackDst != null) config.relayEndpoints() else emptyList()
        val wsPath = if (isTestDc) Const.WS_PATH_TEST else Const.WS_PATH
        val domains = Const.wsDomains(dc, isMedia)
    }

    fun serve(
        client: DataStream,
        label: String,
        dc: Int,
        isTestDc: Boolean,
        isMedia: Boolean,
        relayInit: ByteArray,
        ctx: CryptoCtx,
        protoInt: Int,
        remote: Boolean = false,
    ) {
        val req = Request(label, dc, isTestDc, isMedia)
        val started = System.nanoTime()
        val startedAt = System.currentTimeMillis()

        // Racing without a network only burns the battery and the cooldowns.
        if (!NetworkBinder.awaitOnline(OFFLINE_WAIT_MS) { !client.isAlive() }) {
            Logger.i("[$label] ${req.name}: no network")
            return
        }

        if (!isTestDc) recent.getOrPut(req.dcKey) { Recent(dc, isMedia) }.askedAt = startedAt

        val up = open(req, client, relayInit) ?: return
        val link = up.link!!
        val connectMs = (System.nanoTime() - started) / 1_000_000
        up.onWin()
        onWon(req, up)
        Stats.recordConnect(connectMs, up.route.tag)
        Logger.i("[$label] ${req.name} -> ${up.route.tag} ${up.detail} (${connectMs}ms)")

        val splitter = if (up.useSplitter) MsgSplitter(relayInit, protoInt) else null
        val watch = sessions.open(label, client, link, up.peer, up.keepaliveMs, remote) { s ->
            // No answer yet. Waiting for Telegram to give up takes 12-25 s,
            // asking the other routes takes one or two.
            val found = if (isTestDc) null else scout(req, avoid = up.route)
            if (found != null && found.path != up.path) s.giveUp("${found.route.tag} answers, this one does not")
        }
        val session = try {
            Bridge.run(client, link, label, ctx, splitter, watch) {
                memory.answered(req.dcKey, up.route)
                up.onAnswer()
            }
        } finally {
            sessions.done(watch)
            link.abort()
        }
        onSessionEnd(req, up.route, session, startedAt)
        runCatching { up.onEnd(session) }
    }

    /** An upstream that has taken the relay init, or null when there is none or the client left. */
    private fun open(req: Request, client: DataStream, relayInit: ByteArray): Upstream? {
        for (attempt in 1..MAX_TRIES) {
            if (!req.isTestDc && memory.doubtful(req.dcKey)) scout(req)
            val up = fromPool(req) ?: race(req) ?: break
            if (!client.isAlive()) {
                Logger.d("[${req.label}] client left while connecting")
                up.discard()
                return null
            }
            try {
                up.link!!.send(listOf(relayInit))
                return up
            } catch (e: Exception) {
                // Closed between opening and using it; Telegram has sent nothing yet that could be lost.
                Logger.i("[${req.label}] ${req.name} ${up.route.tag} closed before use ($e), trying again")
                up.close()
            }
        }
        Logger.w("[${req.label}] ${req.name} no route available")
        return null
    }

    /**
     * Direct WebSockets are available unless the DC is not configured or
     * Telegram redirected every domain of it recently.
     */
    private fun hasDirect(req: Request): Boolean {
        if (req.target == null) return false
        val until = wsBlacklistUntil[req.dcKey] ?: return true
        if (until > System.currentTimeMillis()) return false
        wsBlacklistUntil.remove(req.dcKey, until)
        return true
    }

    // ---------------------------------------------------- opened in advance

    private fun fromPool(req: Request): Upstream? {
        if (req.isTestDc) return null
        val direct = hasDirect(req)
        val relayLeads = config.relayFirst || memory.preferred(req.dcKey) == Route.RELAY
        return (if (relayLeads) relayFromPool(req) else null)
            ?: (if (direct) directFromPool(req) else null)
            ?: (if (!relayLeads && !direct) relayFromPool(req) else null)
    }

    private fun directFromPool(req: Request): Upstream? {
        // A pooled socket proves that a connection can be opened, not that
        // anything gets through it: after a silent session they all go.
        if (memory.isDead(req.dcKey, Route.DIRECT)) return null
        val preferred = memory.preferred(req.dcKey)
        if (preferred != null && preferred != Route.DIRECT && preferred != Route.FRONTED) return null
        val ws = wsPool.get(req.dc, req.isMedia, req.target!!, req.domains) ?: return null
        return Upstream(
            Route.POOL, "via ${req.target}", WsLink(ws), useSplitter = true, peer = Route.DIRECT.tag,
        )
    }

    private fun relayFromPool(req: Request): Upstream? {
        val dst = req.fallbackDst ?: return null
        if (req.endpoints.isEmpty() || memory.isDead(req.dcKey, Route.RELAY)) return null
        val pooled = relayPool.get(req.dc, dst, req.endpoints) ?: return null
        return relayUpstream(pooled.endpoint, "${pooled.endpoint} (pooled)", pooled.ws)
    }

    // ------------------------------------------------------------- the race

    private fun race(req: Request): Upstream? {
        runRace(req)?.let { return it }
        if (!NetworkBinder.bypassing() || !NetworkBinder.online()) return null
        Logger.w("Nothing works outside the VPN: using it for ${BYPASS_PAUSE_MS / 60_000} min")
        NetworkBinder.pauseBypass(BYPASS_PAUSE_MS)
        return runRace(req)
    }

    private fun runRace(req: Request): Upstream? {
        val attempts = attempts(req, memory.preferred(req.dcKey), LinkedHashSet(memory.dead(req.dcKey)))
        if (attempts.isNotEmpty()) {
            Logger.d("[${req.label}] ${req.name} race: " + attempts.joinToString(" ") { "${it.route.tag}@${it.delayMs}" })
        }
        return Racer.race(attempts, executor, RACE_DEADLINE_MS) { a, e -> onAttemptFailed(req, a, e) }
    }

    private class Scouting(val task: FutureTask<Upstream?>, val startedAt: Long)

    /**
     * Finds the route over which Telegram really answers, which an open
     * connection does not prove: filters often let the handshake through and
     * drop what follows. Asks over all of them, a little apart, and remembers
     * the first that answers, so that the next connections take it. Everyone who
     * asks for the same DC at the same time shares the result.
     */
    private fun scout(req: Request, avoid: Route? = null): Upstream? {
        val now = System.currentTimeMillis()
        val mine = FutureTask { runScouting(req, avoid) }
        val current = synchronized(scouting) {
            scouting[req.dcKey]?.takeIf { !it.task.isDone || now - it.startedAt in 0 until SCOUT_PAUSE_MS }
                ?: Scouting(mine, now).also { scouting[req.dcKey] = it }
        }
        if (current.task === mine) mine.run()
        return try {
            current.task.get(SCOUT_DEADLINE_MS + 2_000, TimeUnit.MILLISECONDS)
        } catch (e: InterruptedException) {
            throw e
        } catch (e: Exception) {
            null
        }
    }

    private fun runScouting(req: Request, avoid: Route?): Upstream? {
        val last = LinkedHashSet(memory.dead(req.dcKey))
        if (avoid != null) last.add(avoid.underlying)
        val hint = (memory.preferred(req.dcKey) ?: memory.latestWin())?.takeIf { it !in last }
        val started = System.nanoTime()
        val attempts = attempts(req, hint, last).map { a ->
            Attempt(a.route, a.detail, a.delayMs) {
                val up = a.run()
                val failure = try {
                    MtprotoProbe.check(up.link!!, if (req.isMedia) -req.dc else req.dc, SCOUT_ANSWER_MS)
                } finally {
                    up.close()
                }
                if (failure != null) {
                    up.onSilence()
                    throw java.io.IOException(failure)
                }
                // The connection is used up; what it has shown is what counts.
                Upstream(up.route, up.detail, path = up.path, onWin = up.onWin, onAnswer = up.onAnswer)
            }
        }
        val found = Racer.race(attempts, executor, SCOUT_DEADLINE_MS) { a, e ->
            Logger.d("[${req.label}] ${req.name} scouting: ${a.route.tag} ${a.detail}: ${e.message ?: e}")
        }
        val ms = (System.nanoTime() - started) / 1_000_000
        if (found == null) {
            Logger.i("[${req.label}] ${req.name}: Telegram answers over no route (${ms}ms)")
            return null
        }
        found.onWin()
        found.onAnswer()
        memory.answered(req.dcKey, found.route)
        Logger.i("[${req.label}] ${req.name}: Telegram answers over ${found.route.tag} ${found.detail} (${ms}ms)")
        return found
    }

    /** Everything that can be tried for [req], in order: [preferred] first, [last] at the end. */
    private fun attempts(req: Request, preferred: Route?, last: LinkedHashSet<Route>): List<Attempt> {
        val now = System.currentTimeMillis()
        val direct = hasDirect(req)
        if (req.target == null) {
            Logger.d("[${req.label}] DC${req.dc} not in config -> fallback")
        } else if (!direct) {
            Logger.d("[${req.label}] ${req.name} WS blacklisted -> fallback")
        }

        // Upstream skips the direct route after a timeout; here it is only tried last.
        if (req.target != null &&
            (now < (ipFailUntil[req.target] ?: 0L) || now < (dcFailUntil[req.dcKey] ?: 0L))
        ) {
            last.add(Route.DIRECT)
        }

        val cfTargets = if (config.fallbackCfproxy && !req.isTestDc) cfTargets(req.dc, now) else emptyList()
        val relays = if (req.fallbackDst != null) relayPool.availableEndpoints(req.endpoints) else emptyList()
        val tcpReady = req.fallbackDst != null && now >= (tcpRetryAfter[req.fallbackDst] ?: 0L)

        val plan = RoutePlanner.plan(
            RoutePlanner.Input(
                hasDirect = direct,
                frontingFirst = config.frontingFirst,
                relayCount = relays.size,
                relayFirst = config.relayFirst,
                cfCount = cfTargets.size,
                hasTcp = tcpReady,
                preferred = preferred,
                demoted = last,
            )
        )
        return plan.mapNotNull { p ->
            when (p.route) {
                Route.DIRECT -> directAttempt(p, req, sni = null)
                Route.FRONTED -> directAttempt(
                    p, req, sni = config.frontingSni.ifBlank { ProxyConfig.DEFAULT_FRONTING_SNI },
                )
                Route.RELAY -> relays.getOrNull(p.index)?.let { relayAttempt(p, req, it) }
                Route.CF -> cfTargets.getOrNull(p.index)?.let { (base, tls) -> cfAttempt(p, base, tls, req.dc) }
                Route.TCP -> tcpAttempt(p, req.fallbackDst!!)
                Route.POOL -> null
            }
        }
    }

    /**
     * (base domain, tls) pairs for the CF part of the race, best first: per
     * domain the mode [CfModes] prefers, then the other one; pairs that failed
     * recently are skipped. When every pair is cooling down, one probe in the
     * preferred mode is still made rather than leaving CF out entirely.
     */
    private fun cfTargets(dc: Int, now: Long): List<Pair<String, Boolean>> {
        val allowTls = !config.disableSecure
        val bases = Balancer.getDomainsForDc(dc)
        val out = ArrayList<Pair<String, Boolean>>(RoutePlanner.MAX_CF_ATTEMPTS)
        for (base in bases.take(CF_DOMAINS_SCANNED)) {
            for (tls in CfModes.modesFor(base, allowTls, true, now)) {
                if (out.size < RoutePlanner.MAX_CF_ATTEMPTS) out.add(base to tls)
            }
            if (out.size >= RoutePlanner.MAX_CF_ATTEMPTS) break
        }
        if (out.isEmpty() && bases.isNotEmpty()) {
            out.add(bases.first() to CfModes.preferredMode(allowTls, true, now))
        }
        return out
    }

    // --------------------------------------------------------------- attempts

    private fun directAttempt(p: RoutePlanner.Planned, req: Request, sni: String?): Attempt {
        val route = if (sni == null) Route.DIRECT else Route.FRONTED
        val target = req.target!!
        return Attempt(route, "via $target", p.delayMs) {
            val ticket = wsPool.ticket()
            val startedAt = System.currentTimeMillis()
            for (domain in req.domains) {
                try {
                    val ws = RawWebSocket.connect(
                        host = target, domain = domain, timeoutMs = HANDSHAKE_TIMEOUT_MS,
                        path = req.wsPath, sni = sni, bufferSize = config.bufferSize,
                        connectTimeoutMs = CONNECT_TIMEOUT_MS,
                    )
                    return@Attempt Upstream(
                        route, "wss://$domain${req.wsPath} via $target", WsLink(ws), useSplitter = true,
                        recycle = if (req.isTestDc) null else ({ wsPool.offer(req.dc, req.isMedia, ws, ticket) }),
                        peer = Route.DIRECT.tag,
                        onSilence = { memory.silent(req.dcKey, route, startedAt) },
                    )
                } catch (e: WsHandshakeError) {
                    if (!e.isRedirect) throw e
                    Logger.w("${req.name} got ${e.statusCode} from $domain -> ${e.location ?: "?"}")
                }
            }
            throw AllRedirects(req.dc)
        }
    }

    private fun relayAttempt(p: RoutePlanner.Planned, req: Request, ep: RelayEndpoint): Attempt =
        Attempt(Route.RELAY, ep.id, p.delayMs) {
            val dst = req.fallbackDst!!
            val ws = try {
                ep.connect(dst, req.dc, HANDSHAKE_TIMEOUT_MS, config.bufferSize, CONNECT_TIMEOUT_MS)
            } catch (e: Exception) {
                relayPool.reportFailure(ep, e)
                throw e
            }
            relayUpstream(ep, "$ep for $dst", ws) {
                relayPool.reportSuccess(ep)
                if (!req.isTestDc) relayPool.ensureWarm(req.dc, dst, req.endpoints)
            }
        }

    private fun relayUpstream(ep: RelayEndpoint, detail: String, ws: RawWebSocket, onWin: () -> Unit = {}) =
        Upstream(
            Route.RELAY, detail, WsLink(ws),
            onWin = onWin,
            keepaliveMs = KEEPALIVE_MS,
            peer = ep.id,
            path = ep.id,
            onSilence = { relayPool.reportFailure(ep, java.io.IOException("no answer")) },
            onEnd = { s -> onRelaySessionEnd(ep, s) },
        )

    private fun cfAttempt(p: RoutePlanner.Planned, base: String, tls: Boolean, dc: Int): Attempt {
        val domain = "kws$dc.$base"
        val mode = CfModes.modeName(tls)
        return Attempt(Route.CF, "$domain $mode", p.delayMs) {
            val ws = try {
                RawWebSocket.connect(
                    host = domain, domain = domain, timeoutMs = HANDSHAKE_TIMEOUT_MS,
                    bufferSize = config.bufferSize, secure = tls,
                    connectTimeoutMs = CONNECT_TIMEOUT_MS,
                )
            } catch (e: Exception) {
                CfModes.reportFailure(base, tls)
                throw e
            }
            Upstream(
                Route.CF, "$domain ($mode)", WsLink(ws), useSplitter = true,
                keepaliveMs = KEEPALIVE_MS,
                path = "$base|$mode",
                onAnswer = {
                    CfModes.reportSuccess(base, tls)
                    if (Balancer.updateDomainForDc(dc, base)) Logger.i("Switched active CF domain for DC$dc")
                },
                onSilence = { CfModes.reportFailure(base, tls) },
                onEnd = { s -> onCfSessionEnd("DC$dc", base, tls, s) },
            )
        }
    }

    private fun tcpAttempt(p: RoutePlanner.Planned, dst: String): Attempt =
        Attempt(Route.TCP, "$dst:443", p.delayMs) {
            val s = try {
                Tls.connectPlain(dst, 443, CONNECT_TIMEOUT_MS, config.bufferSize)
            } catch (e: Exception) {
                val failures = (tcpFailures[dst] ?: 0) + 1
                tcpFailures[dst] = failures
                val delay = minOf(TCP_BACKOFF_INITIAL_MS shl minOf(failures - 1, 7), TCP_BACKOFF_MAX_MS)
                tcpRetryAfter[dst] = System.currentTimeMillis() + delay
                Logger.d("TCP fallback to $dst:443 failed ($e); retry in ${delay / 1000}s")
                throw e
            }
            Upstream(
                Route.TCP, "$dst:443", TcpLink(SocketStream(s)),
                onWin = {
                    tcpFailures.remove(dst)
                    tcpRetryAfter.remove(dst)
                },
            )
        }

    // ------------------------------------------------------------ bookkeeping

    private fun onAttemptFailed(req: Request, a: Attempt, e: Throwable) {
        val now = System.currentTimeMillis()
        val label = req.label
        val what = when (e) {
            is SocketTimeoutException -> "timed out"
            is WsHandshakeError -> e.statusLine
            else -> e.toString().take(120)
        }
        when (a.route) {
            Route.DIRECT, Route.FRONTED -> {
                Stats.wsErrors.incrementAndGet()
                when {
                    e is AllRedirects -> {
                        wsBlacklistUntil[req.dcKey] = now + WS_BLACKLIST_COOLDOWN_MS
                        Logger.w("[$label] ${req.name} blacklisted for WS for ${WS_BLACKLIST_COOLDOWN_MS / 1000}s (all 302)")
                    }
                    a.route == Route.DIRECT && e is SocketTimeoutException && req.target != null -> {
                        ipFailUntil[req.target] = now + IP_FAIL_COOLDOWN_MS
                        Logger.i("[$label] ${req.name} WS connect to ${req.target} timed out, deprioritized")
                    }
                    a.route == Route.DIRECT -> {
                        dcFailUntil[req.dcKey] = now + DC_FAIL_COOLDOWN_MS
                        Logger.i("[$label] ${req.name} WS failed ($what)")
                    }
                    else -> Logger.i("[$label] ${req.name} fronted WS failed ($what)")
                }
            }
            else -> Logger.i("[$label] ${req.name} ${a.route.tag} ${a.detail} failed ($what)")
        }
    }

    private fun onWon(req: Request, up: Upstream) {
        when (up.route) {
            Route.POOL, Route.DIRECT, Route.FRONTED -> {
                if (req.target != null) ipFailUntil.remove(req.target)
                dcFailUntil.remove(req.dcKey)
                wsPool.reportSuccess(req.dc, req.isMedia)
                Stats.connectionsWs.incrementAndGet()
                if (up.route == Route.FRONTED) Stats.connectionsFronting.incrementAndGet()
            }
            Route.RELAY -> Stats.connectionsRelay.incrementAndGet()
            Route.CF -> Stats.connectionsCfproxy.incrementAndGet()
            Route.TCP -> Stats.connectionsTcpFallback.incrementAndGet()
        }
    }

    /**
     * True when Telegram's client asked for something and got nothing: typical
     * of a DPI box that lets the handshake through and then drops the flow.
     */
    private fun gotNoAnswer(s: Bridge.Session): Boolean =
        s.downBytes == 0L && s.upBytes > 0L && when (s.end) {
            Bridge.End.DEAD, Bridge.End.UPSTREAM -> true
            Bridge.End.CLIENT -> s.durationMs >= GAVE_UP_MS
            Bridge.End.CLOSED -> false
        }

    private fun onSessionEnd(req: Request, route: Route, s: Bridge.Session, startedAt: Long) {
        val direct = route.underlying == Route.DIRECT || route == Route.FRONTED
        if (s.downBytes >= PROOF_BYTES) {
            memory.proved(req.dcKey, route)
        } else if (gotNoAnswer(s) || (direct && CfModes.frozen(tls = true, s))) {
            onSilentSession(req, route, startedAt)
            return
        }
        // It worked for a while and then broke down.
        if (s.end == Bridge.End.DEAD) memory.trouble(req.dcKey)
    }

    private fun onSilentSession(req: Request, route: Route, startedAt: Long) {
        if (route.underlying == Route.DIRECT || route == Route.FRONTED) wsPool.discard(req.dc, req.isMedia)
        if (route == Route.RELAY) relayPool.discard(req.dc)
        val penalty = memory.silent(
            req.dcKey, route, startedAt,
            // Each relay has its own record, so the next one gets its chance first.
            tolerated = when (route) {
                Route.CF -> CF_TOLERATED
                Route.RELAY -> maxOf(0, req.endpoints.size - 1)
                else -> 0
            },
        )
        if (penalty > 0) {
            Logger.w(
                "[${req.label}] ${route.underlying.tag} route for DC${req.dcKey} gave no answer, " +
                    "the others go first for ${penalty / 1000}s"
            )
        }
    }

    // --------------------------------------------- back to the direct route

    private class Recent(val dc: Int, val isMedia: Boolean) {
        @Volatile
        var askedAt = 0L

        // Used by the housekeeping thread, except for what a finished check changes.
        @Volatile
        var checkAt = 0L

        @Volatile
        var failures = 0

        @Volatile
        var checking = false
    }

    /**
     * Once a detour works the router sticks to it, so a hiccup of the direct
     * route would leave Telegram on a slower one for good. Checks now and then
     * whether Telegram answers directly again, without putting a real session at
     * risk. Called every few seconds.
     */
    fun maintain(now: Long = System.currentTimeMillis()) {
        if (config.relayFirst || !NetworkBinder.online()) return
        for ((dcKey, r) in recent) {
            val preferred = memory.preferred(dcKey)
            val detour = (preferred != null && preferred != Route.DIRECT && preferred != Route.FRONTED) ||
                memory.isDead(dcKey, Route.DIRECT)
            val target = config.dcRedirects[r.dc]
            if (!detour || target == null || now - r.askedAt !in 0..RECENT_MS) {
                r.checkAt = 0L
                r.failures = 0
                continue
            }
            if (r.checkAt == 0L) r.checkAt = now + RECOVERY_CHECK_MS
            if (r.checking || now < r.checkAt) continue
            r.checking = true
            runCatching { executor.execute { checkDirect(dcKey, r, target) } }.onFailure { r.checking = false }
        }
    }

    private fun checkDirect(dcKey: String, r: Recent, target: String) {
        try {
            val answer = runCatching {
                val ws = RawWebSocket.connect(
                    host = target, domain = Const.wsDomains(r.dc, r.isMedia).first(),
                    timeoutMs = HANDSHAKE_TIMEOUT_MS, bufferSize = config.bufferSize,
                    connectTimeoutMs = CONNECT_TIMEOUT_MS,
                )
                try {
                    MtprotoProbe.check(ws, if (r.isMedia) -r.dc else r.dc)
                } finally {
                    ws.abort()
                }
            }.getOrElse { it.toString() }
            if (answer == null && memory.recovered(dcKey, Route.DIRECT)) {
                ipFailUntil.remove(target)
                dcFailUntil.remove(dcKey)
                Logger.i("Direct route for DC$dcKey works again")
                r.failures = 0
            } else {
                r.failures++
                Logger.d("Direct route for DC$dcKey is still out (${answer ?: "unreliable"})")
            }
            r.checkAt = System.currentTimeMillis() +
                minOf(RECOVERY_CHECK_MS shl minOf(r.failures, 10), RECOVERY_CHECK_MAX_MS)
        } finally {
            r.checking = false
        }
    }

    /**
     * A CF proxy session the network froze: that domain and mode sit out the
     * cooldown so the next connection goes elsewhere, and repeated freezes put
     * the whole mode behind the other one.
     */
    private fun onCfSessionEnd(label: String, base: String, tls: Boolean, s: Bridge.Session) {
        val frozen = CfModes.frozen(tls, s)
        if (frozen || gotNoAnswer(s)) CfModes.reportFailure(base, tls)
        if (!frozen) return
        val mode = CfModes.modeName(tls)
        if (CfModes.reportFreeze(tls)) {
            Logger.w(
                "[$label] CF over $mode froze (^${Const.humanBytes(s.upBytes)} " +
                    "v${Const.humanBytes(s.downBytes)}): ${CfModes.modeName(!tls)} first for " +
                    "${CfModes.FREEZE_PENALTY_MS / 60_000} min"
            )
        } else {
            Logger.i("[$label] CF over $mode looks frozen, trying another domain next")
        }
    }

    /** A Worker session the network froze: its other variant (or another relay) leads for a while. */
    private fun onRelaySessionEnd(ep: RelayEndpoint, s: Bridge.Session) {
        if (!ep.cloudflare || !CfModes.frozen(ep.secure, s)) {
            if (gotNoAnswer(s)) relayPool.reportFailure(ep, java.io.IOException("no answer"))
            return
        }
        relayPool.reportFrozen(ep)
        Logger.w(
            "Worker $ep froze (^${Const.humanBytes(s.upBytes)} v${Const.humanBytes(s.downBytes)}), " +
                "demoted for ${CfModes.FREEZE_PENALTY_MS / 60_000} min"
        )
    }
}
