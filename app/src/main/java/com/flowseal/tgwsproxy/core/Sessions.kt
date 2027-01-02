package com.flowseal.tgwsproxy.core

import com.flowseal.tgwsproxy.net.DataStream
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Decides whether a session is still alive. Pure, so that the thresholds can be
 * unit-tested.
 *
 * A dead flow is the usual way for Telegram to "hang": the connection looks
 * open, requests go in and nothing comes out until the app gives up after
 * 12-25 s. Noticing it here in half the time lets Telegram reconnect, and the
 * router take another route.
 */
object Health {

    class Signals(
        /** The write in progress has been going on for this long, 0 = none. */
        val writingMs: Long = 0,
        /** Silence since the first byte sent after the last answer, 0 = nothing is waiting. */
        val unansweredMs: Long = 0,
        /** The same, but only messages from Telegram count, not e.g. the PONGs of a relay. */
        val waitingMs: Long = unansweredMs,
        /** Bytes sent since the last answer. */
        val unansweredBytes: Long = 0,
        /** Telegram has answered at least once. */
        val everAnswered: Boolean = true,
        /** Silence in the middle of an incoming message, 0 = not in the middle of one. */
        val midMessageMs: Long = 0,
        /** Silence since a PING, 0 = none is waiting. */
        val afterPingMs: Long = 0,
        /** This kind of server is known to answer PINGs. */
        val pingsWork: Boolean = false,
        /** The default network changed under this session and it has shown no life since. */
        val suspect: Boolean = false,
    )

    sealed class Verdict {
        object Fine : Verdict()

        /** Ask for a sign of life. */
        object Ping : Verdict()

        class Dead(val why: String) : Verdict()
    }

    /** A new connection without an answer for this long is worth a look at the other routes. */
    const val DOUBT_MS = 2_500L

    const val STUCK_WRITE_MS = 40_000L
    const val MID_MESSAGE_MS = 12_000L
    const val FIRST_ANSWER_MS = 8_000L
    const val PING_AFTER_MS = 5_000L
    const val PONG_MS = 6_000L

    /** While nobody waits for an answer, the phone may pass a spot without coverage first. */
    const val IDLE_PONG_MS = 20_000L

    /** Uploads queue up in the socket buffers: on a slow uplink (10 KB/s) they need this much longer. */
    private fun transferMs(bytes: Long): Long = bytes / 10

    /** True when a new session should have been answered by now. */
    fun doubtful(s: Signals): Boolean =
        !s.everAnswered && s.writingMs == 0L && s.midMessageMs == 0L &&
            s.waitingMs > DOUBT_MS + transferMs(s.unansweredBytes)

    fun judge(s: Signals): Verdict {
        if (s.writingMs > STUCK_WRITE_MS) return Verdict.Dead("does not accept data")
        if (s.writingMs > 0) return Verdict.Fine // still pushing, nothing to conclude yet
        if (s.midMessageMs > MID_MESSAGE_MS) return Verdict.Dead("stalled in the middle of a message")

        val slack = transferMs(s.unansweredBytes)
        val patience = if (s.unansweredMs > 0 || s.suspect) PONG_MS else IDLE_PONG_MS
        if (s.afterPingMs > patience + slack && (s.pingsWork || s.suspect)) {
            return Verdict.Dead("no reaction to a ping")
        }
        if (!s.everAnswered && s.midMessageMs == 0L && s.waitingMs > FIRST_ANSWER_MS + slack) {
            return Verdict.Dead("never answered")
        }
        if (s.suspect && s.unansweredMs > FIRST_ANSWER_MS + slack) {
            return Verdict.Dead("silent since the network changed")
        }
        if (s.afterPingMs == 0L && (s.suspect || s.unansweredMs > PING_AFTER_MS + slack)) return Verdict.Ping
        return Verdict.Fine
    }
}

/**
 * The live sessions of an engine and the watchdog over them. Keeps idle ones
 * alive, hangs up on dead ones, and can close all of them at once.
 */
class Sessions(
    /** Called when data moves, at most about once a second per session; `remote` = a client on another device. */
    private val onTraffic: (remote: Boolean) -> Unit = {},
) {

    private companion object {
        const val TICK_MS = 1_000L
        const val TRAFFIC_STEP_NANOS = 1_000_000_000L

        /** The clock on the wall ran this much ahead of the processor's: the device was asleep. */
        const val SLEPT_MS = 30_000L
    }

    /** Why a session was ended; [dead] when the watchdog found no life in it. */
    class HangUp(val reason: String, val dead: Boolean)

    inner class Session(
        val label: String,
        private val client: DataStream,
        private val link: Link,
        /** What kind of server is on the other side; whether it answers PINGs is remembered per kind. */
        private val peer: String,
        /** Ping after this much silence, 0 = only when something looks wrong. */
        private val keepaliveMs: Long,
        /** The client is on another device. */
        private val remote: Boolean,
        /** Called once, on a thread of its own, when the first answer is late; see [giveUp]. */
        private val onDoubt: (Session) -> Unit,
    ) {
        /** When the first byte after the last answer was sent, 0 = nothing is waiting for one. */
        @Volatile
        private var waitingSince = 0L

        @Volatile
        private var waitingBytes = 0L

        @Volatile
        private var answered = false

        @Volatile
        private var suspectSince = 0L

        private var doubted = false // used by the clock thread

        @Volatile
        private var trafficAt = 0L

        private val hungUp = AtomicReference<HangUp?>(null)

        /** Set when this session was ended from here rather than by one of its sides. */
        val verdict: HangUp? get() = hungUp.get()

        /** Call before [bytes] from Telegram's client are passed on. */
        fun sending(bytes: Int) {
            waitingBytes += bytes
            if (waitingSince == 0L) waitingSince = System.nanoTime() or 1L
            traffic()
        }

        /** Call when something came back. */
        fun received() {
            answered = true
            waitingSince = 0L
            waitingBytes = 0L
            traffic()
        }

        private fun traffic() {
            val now = System.nanoTime() or 1L
            val last = trafficAt
            if (last != 0L && now - last < TRAFFIC_STEP_NANOS) return
            trafficAt = now
            onTraffic(remote)
        }

        /** Silence with data waiting for an answer, ms; 0 when nothing is waiting. */
        fun unansweredMs(now: Long = System.nanoTime()): Long {
            val since = waitingSince
            if (since == 0L) return 0L
            // Part of an answer counts: a big one takes its time on a slow network.
            return maxOf(1L, (now - latest(since, link.lastReadNanos)) / 1_000_000)
        }

        private fun signals(now: Long): Health.Signals {
            val quiet = maxOf(0L, (now - link.lastReadNanos) / 1_000_000)
            val afterPing = link.silentAfterPingMs(now)
            return Health.Signals(
                writingMs = link.writingForMs(now),
                unansweredMs = unansweredMs(now),
                waitingMs = waitingSince.let { if (it == 0L) 0L else maxOf(1L, (now - it) / 1_000_000) },
                unansweredBytes = waitingBytes,
                everAnswered = answered,
                midMessageMs = if (link.midMessage) quiet else 0L,
                afterPingMs = if (afterPing == 0L) 0L else maxOf(1L, minOf(afterPing, quiet)),
                pingsWork = link.answersPings || peer in pingable,
                suspect = suspectSince != 0L && link.lastReadNanos - suspectSince < 0,
            )
        }

        internal fun check(now: Long) {
            if (link.answersPings) pingable.add(peer)
            val signals = signals(now)
            if (!doubted && Health.doubtful(signals)) {
                doubted = true
                runCatching { helpers.execute { onDoubt(this) } }
            }
            when (val v = Health.judge(signals)) {
                is Health.Verdict.Dead -> hangUp(HangUp(v.why, dead = true))
                is Health.Verdict.Ping -> ping()
                is Health.Verdict.Fine -> {
                    if (keepaliveMs > 0 && (now - link.lastSendNanos) / 1_000_000 >= keepaliveMs) ping()
                }
            }
        }

        /** Hangs up unless Telegram has answered in the meantime. */
        fun giveUp(why: String) {
            if (!answered) hangUp(HangUp(why, dead = true))
        }

        internal fun ping() {
            // On another thread: even a tiny write blocks when the buffers are full.
            runCatching { helpers.execute { link.ping() } }
        }

        internal fun suspect() {
            suspectSince = System.nanoTime() or 1L
        }

        internal fun overNetwork(gone: (android.net.Network) -> Boolean): Boolean =
            link.network?.let(gone) ?: false

        internal fun hangUp(why: HangUp) {
            if (!hungUp.compareAndSet(null, why)) return
            Logger.d("[$label] hanging up: ${why.reason}")
            // The client first: it can then reconnect while the other side is still being closed.
            runCatching { helpers.execute { closeBoth() } }.onFailure { closeBoth() }
        }

        private fun closeBoth() {
            runCatching { client.close() }
            runCatching { link.abort() }
        }
    }

    private val live: MutableSet<Session> =
        java.util.Collections.newSetFromMap(ConcurrentHashMap<Session, Boolean>())

    /** Kinds of servers that were seen answering a PING. */
    private val pingable: MutableSet<String> =
        java.util.Collections.newSetFromMap(ConcurrentHashMap<String, Boolean>())

    private val clock = ScheduledThreadPoolExecutor(1) { r ->
        Thread(r, "watchdog").apply { isDaemon = true }
    }.apply { removeOnCancelPolicy = true }

    private val helpers: ExecutorService = Executors.newCachedThreadPool { r ->
        Thread(r, "watchdog-io").apply { isDaemon = true }
    }

    private var ticking: ScheduledFuture<*>? = null // guarded by this

    /** Clock on the wall minus the processor's, which stops while the device sleeps. */
    private var clockGapMs = 0L // guarded by this until ticking, then used by the clock thread

    /** Set while no sessions are wanted: those that were still being set up end as they begin. */
    @Volatile
    private var closedFor: HangUp? = null

    val size: Int get() = live.size

    fun open(
        label: String,
        client: DataStream,
        link: Link,
        peer: String,
        keepaliveMs: Long,
        remote: Boolean = false,
        onDoubt: (Session) -> Unit = {},
    ): Session {
        val s = Session(label, client, link, peer, keepaliveMs, remote, onDoubt)
        live.add(s)
        closedFor?.let { s.hangUp(it) }
        startTicking()
        return s
    }

    fun done(s: Session) {
        live.remove(s)
    }

    @Synchronized
    private fun startTicking() {
        if (ticking != null || clock.isShutdown) return
        clockGapMs = clockGap()
        ticking = runCatching {
            clock.scheduleWithFixedDelay(::tick, TICK_MS, TICK_MS, TimeUnit.MILLISECONDS)
        }.getOrNull()
    }

    private fun clockGap(): Long = System.currentTimeMillis() - System.nanoTime() / 1_000_000

    private fun tick() {
        synchronized(this) {
            // No sessions, no wake-ups.
            if (live.isEmpty()) {
                ticking?.cancel(false)
                ticking = null
                return
            }
        }
        val gap = clockGap()
        val slept = gap - clockGapMs > SLEPT_MS
        clockGapMs = gap
        // No keepalives went out meanwhile, so the connections may be gone.
        // Better to find out now than when Telegram needs them.
        if (slept) for (s in live) s.ping()

        val now = System.nanoTime()
        for (s in live) runCatching { s.check(now) }
    }

    /**
     * The network changed: sessions over one that is gone are dead, the others
     * have to show that they are not.
     */
    fun onNetworkChanged(change: NetworkBinder.Change) {
        var dropped = 0
        for (s in live) {
            if (s.overNetwork { !change.exists(it) }) {
                s.hangUp(HangUp("its network is gone", dead = false))
                dropped++
            } else if (change.online) {
                s.suspect()
            }
        }
        if (dropped > 0) Logger.i("$dropped session(s) of the old network closed")
    }

    /** Ends every session, those that are still being set up included, until [reopen]. */
    fun close(why: String) {
        val reason = HangUp(why, dead = false)
        closedFor = reason
        for (s in live) s.hangUp(reason)
    }

    fun reopen() {
        closedFor = null
    }

    fun shutdown() {
        close("proxy stopped")
        clock.shutdownNow()
        helpers.shutdown()
    }

    private fun latest(a: Long, b: Long): Long = if (b - a > 0) b else a
}
