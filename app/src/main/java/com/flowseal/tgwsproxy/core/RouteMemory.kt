package com.flowseal.tgwsproxy.core

import java.util.concurrent.ConcurrentHashMap

/**
 * What the sessions so far have shown about the routes to each DC on the
 * current network. Only an answer from Telegram counts as success: filters
 * often let the handshake through and drop everything after it.
 */
class RouteMemory(private val clock: () -> Long = System::currentTimeMillis) {

    companion object {
        /** How long a route that worked goes first. */
        const val PREFERENCE_TTL_MS = 15 * 60_000L

        /** A route without answers is tried last for this long, doubling each time it happens again. */
        const val PENALTY_MS = 90_000L
        const val MAX_PENALTY_MS = 30 * 60_000L

        /** A route that keeps failing real sessions is not trusted because a tiny test passed. */
        const val MAX_RECOVERIES = 3

        /** How long a silent session casts doubt on everything that has not been proved on this network. */
        const val TROUBLE_TTL_MS = 10 * 60_000L
    }

    private class Win(val route: Route, val at: Long)
    private class Failure(val at: Long, val until: Long, val count: Int)
    private data class Key(val dc: String, val route: Route)

    private val wins = ConcurrentHashMap<String, Win>()
    private val failures = ConcurrentHashMap<Key, Failure>()

    @Volatile
    private var troubleAt: Long? = null

    fun reset() {
        wins.clear()
        failures.clear()
        troubleAt = null
    }

    /**
     * True when it takes more than an open connection to trust a route to [dc]:
     * none has answered lately, and on this network some open and stay silent.
     */
    fun doubtful(dc: String): Boolean {
        val since = troubleAt ?: return false
        return clock() - since in 0 until TROUBLE_TTL_MS && preferred(dc) == null
    }

    /** The route that answered last for any DC: most networks treat them all alike. */
    fun latestWin(): Route? =
        wins.values.maxByOrNull { it.at }?.takeIf { clock() - it.at in 0 until PREFERENCE_TTL_MS }?.route

    /** A session stopped answering: the next one should not take the same route on trust. */
    fun trouble(dc: String) {
        troubleAt = clock()
        wins.remove(dc)
    }

    /** The route that carried data to [dc] last, if that was recent. */
    fun preferred(dc: String): Route? =
        wins[dc]?.takeIf { clock() - it.at in 0 until PREFERENCE_TTL_MS }?.route

    /** True while [route] sits out the penalty for not answering. */
    fun isDead(dc: String, route: Route): Boolean =
        (failures[Key(dc, route.underlying)]?.until ?: 0L) > clock()

    /** Such routes, the one whose penalty ends first leading. */
    fun dead(dc: String): List<Route> {
        val now = clock()
        return failures.entries
            .filter { it.key.dc == dc && it.value.until > now }
            .sortedBy { it.value.until }
            .map { it.key.route }
    }

    /** Telegram answered over [route]: it goes first from now on. */
    fun answered(dc: String, route: Route) {
        val key = Key(dc, route.underlying)
        // The count stays: some filters cut a connection off only after the first kilobytes.
        failures[key]?.let { failures.replace(key, it, Failure(it.at, 0L, it.count)) }
        wins[dc] = Win(key.route, clock())
    }

    /** A session over [route] carried a real amount of data: past failures were accidents. */
    fun proved(dc: String, route: Route) {
        failures.remove(Key(dc, route.underlying))
    }

    /** A background test passed; false when [route] has failed real sessions too often to trust it. */
    fun recovered(dc: String, route: Route): Boolean {
        if ((failures[Key(dc, route.underlying)]?.count ?: 0) > MAX_RECOVERIES) return false
        answered(dc, route)
        return true
    }

    /**
     * A session over [route] that began at [startedAt] got no answer. The first
     * [tolerated] times nothing happens, for routes with several servers behind
     * them. Returns for how long the route is put behind the others, ms.
     */
    fun silent(dc: String, route: Route, startedAt: Long, tolerated: Int = 0): Long {
        val key = Key(dc, route.underlying)
        val now = clock()
        val before = failures[key]
        troubleAt = now
        // Telegram opens several connections at once; together they are one failure.
        if (before != null && before.at >= startedAt) return maxOf(0L, before.until - now)
        val count = (before?.count ?: 0) + 1
        val excess = count - tolerated
        val penalty = if (excess <= 0) 0L else minOf(PENALTY_MS shl minOf(excess - 1, 10), MAX_PENALTY_MS)
        failures[key] = Failure(now, now + penalty, count)
        if (penalty > 0) wins[dc]?.let { if (it.route == key.route) wins.remove(dc, it) }
        return penalty
    }

    fun summary(): String {
        val now = clock()
        val active = wins.entries.filter { now - it.value.at in 0 until PREFERENCE_TTL_MS }.sortedBy { it.key }
        return if (active.isEmpty()) "none" else active.joinToString(", ") { "DC${it.key}=${it.value.route.tag}" }
    }
}
