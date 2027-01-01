package com.flowseal.tgwsproxy.auto

/**
 * Decides, while the proxy waits, whether a connection with the right secret is
 * a reason to switch it on: Telegram also connects while nobody uses it.
 */
class Gate {

    private companion object {
        /** While it is open Telegram tries again all the time. After such a pause it is a new visit. */
        const val NEW_VISIT_MS = 45_000L
        const val LOCAL = 0
        const val REMOTE = 1
    }

    /** When the user switched the proxy off (wall clock), 0 if it was not the user. */
    private var switchedOffAt = 0L

    /** Time since boot of the last connection, from this device and from others. */
    private val lastTry = longArrayOf(Long.MIN_VALUE / 2, Long.MIN_VALUE / 2)

    /**
     * The user switched the proxy off. It has to stay off, although Telegram may
     * be open right now and connects again a second later.
     */
    @Synchronized
    fun switchedOff(wall: Long, now: Long) {
        switchedOffAt = wall
        lastTry.fill(now)
    }

    /** The proxy is on, whatever the reason. */
    @Synchronized
    fun switchedOn() {
        switchedOffAt = 0L
    }

    /**
     * [screen] is null when the app has no access to the usage data; [arrival]
     * is off when the same connection is asked about once more.
     */
    @Synchronized
    fun admit(remote: Boolean, arrival: Boolean, screen: OnScreen?, wall: Long, now: Long): Boolean {
        val who = if (remote) REMOTE else LOCAL
        val newVisit = arrival && now - lastTry[who] >= NEW_VISIT_MS
        lastTry[who] = now
        if (wall < switchedOffAt) switchedOffAt = 0L // the clock was set back

        val byHand = switchedOffAt != 0L
        // Nothing is known about other devices, and little about other profiles.
        if (remote || screen == null) return !byHand || newVisit
        return when {
            screen.telegramSince != null -> screen.telegramSince > switchedOffAt
            screen.otherProfile -> !byHand || newVisit
            else -> screen.busy && !byHand
        }
    }
}
