package com.flowseal.tgwsproxy.core

import com.flowseal.tgwsproxy.net.RawWebSocket
import java.util.concurrent.Executor

/**
 * Open connections waiting to be used, in buckets by [K]. Whatever goes in
 * either comes out alive or is closed here: the servers hang up on idle
 * connections, and one that is dead must not be handed to Telegram.
 */
internal class IdleSockets<K : Any, V : Any>(
    private val maxAgeMs: Long,
    private val executor: Executor,
    private val socketOf: (V) -> RawWebSocket,
) {
    private class Entry<V>(val value: V, val since: Long)

    class Taken<V>(val value: V, val ageMs: Long, val left: Int)

    private val buckets = HashMap<K, ArrayDeque<Entry<V>>>() // guarded by this
    private var generation = 0 // guarded by this

    /**
     * Ask before connecting and pass to [put]: a connection that was started
     * before a [flush] belongs to the old network and is not taken.
     */
    @Synchronized
    fun ticket(): Int = generation

    @Synchronized
    fun size(key: K): Int = buckets[key]?.size ?: 0

    /** Adds a connection, or returns false when it is not wanted; the caller then closes it. */
    @Synchronized
    fun put(key: K, value: V, ticket: Int, limit: Int): Boolean {
        if (ticket != generation || socketOf(value).isBroken) return false
        val bucket = buckets.getOrPut(key) { ArrayDeque() }
        if (bucket.size >= limit) return false
        bucket.addLast(Entry(value, System.currentTimeMillis()))
        return true
    }

    /** The oldest usable connection for [key], or null. */
    fun take(key: K): Taken<V>? {
        while (true) {
            val (entry, left) = synchronized(this) {
                val bucket = buckets[key] ?: return null
                val first = bucket.removeFirstOrNull() ?: return null
                first to bucket.size
            }
            val age = System.currentTimeMillis() - entry.since
            // Nobody else has the entry now, so it is safe to look at the connection.
            if (age in 0..maxAgeMs && socketOf(entry.value).isAlive()) return Taken(entry.value, age, left)
            close(socketOf(entry.value))
        }
    }

    /** Closes what is too old or broken and returns how many that were per key. */
    fun expire(): Map<K, Int> {
        val now = System.currentTimeMillis()
        val stale = ArrayList<RawWebSocket>()
        val counts = HashMap<K, Int>()
        synchronized(this) {
            for ((key, bucket) in buckets) {
                val bad = bucket.filter { now - it.since !in 0 until maxAgeMs || socketOf(it.value).isBroken }
                if (bad.isEmpty()) continue
                bucket.removeAll(bad)
                counts[key] = bad.size
                bad.mapTo(stale) { socketOf(it.value) }
            }
        }
        stale.forEach(::close)
        return counts
    }

    /** Closes the connections of one bucket. */
    fun clear(key: K) {
        val all = synchronized(this) { buckets.remove(key) } ?: return
        for (e in all) drop(socketOf(e.value))
    }

    /** Closes everything, connections that are being opened right now included. */
    fun flush() {
        val all = synchronized(this) {
            generation++
            buckets.values.flatten().also { buckets.clear() }
        }
        for (e in all) drop(socketOf(e.value))
    }

    private fun close(ws: RawWebSocket) = onExecutor(ws) { ws.close() }

    private fun drop(ws: RawWebSocket) = onExecutor(ws) { ws.abort() }

    /** Closing a TLS socket writes to the network, which the calling thread may not be allowed to do. */
    private fun onExecutor(ws: RawWebSocket, block: () -> Unit) {
        runCatching { executor.execute { runCatching(block) } }.onFailure { runCatching { ws.abort() } }
    }
}
