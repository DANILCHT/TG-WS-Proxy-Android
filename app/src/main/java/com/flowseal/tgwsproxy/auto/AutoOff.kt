package com.flowseal.tgwsproxy.auto

/**
 * Decides when Telegram has been left for good and the proxy can be switched
 * off. Asked again and again while the proxy is on.
 */
class AutoOff(
    /** Telegram itself switched the proxy on. */
    private var opened: Boolean,
    /** When the proxy was switched on (wall clock). */
    private val since: Long,
) {

    private companion object {
        /** Without access to the usage data: a change of the network takes Telegram this long. */
        const val RECONNECT_MS = 10_000L

        /** An open Telegram sends something at least every 20 seconds. */
        const val OPEN_MS = 45_000L

        /** For other devices, where there is nothing else to go by. */
        const val REMOTE_MS = 120_000L

        /** More than this between two looks is a file being transferred. */
        const val TRANSFER_BYTES = 32 * 1024L
        const val TRANSFER_PAUSE_MS = 6_000L

        const val NEVER = Long.MIN_VALUE / 2
    }

    /** Times are since boot. */
    class Look(
        val now: Long,
        /** Null without access to the usage data. */
        val screen: OnScreen?,
        /** Connections of Telegram right now. */
        val connections: Int,
        /** Everything transferred so far. */
        val bytes: Long,
        /** When data of this device and of others moved the last time, 0 = never. */
        val localAt: Long = 0L,
        val remoteAt: Long = 0L,
        /** An internet call is going on, in whatever app. */
        val calling: Boolean = false,
    )

    private var leftAt: Long? = null
    private var bytes = -1L
    private var transferAt = NEVER

    fun isTime(look: Look, delayMs: Long): Boolean {
        if (bytes >= 0 && look.bytes - bytes > TRANSFER_BYTES) transferAt = look.now
        bytes = look.bytes

        if (inUse(look)) {
            opened = true
            leftAt = null
            return false
        }
        // It may have been on the screen for a moment between two looks.
        if ((look.screen?.telegramLeftAt ?: 0L) > since) opened = true
        // Switched on by hand in advance: wait for Telegram first.
        if (!opened) return false

        val left = leftAt ?: look.now.also { leftAt = it }
        val delay = if (look.screen == null) maxOf(delayMs, RECONNECT_MS) else delayMs
        return look.now - left >= delay && look.now - transferAt >= TRANSFER_PAUSE_MS
    }

    private fun inUse(look: Look): Boolean {
        if (look.remoteAt != 0L && look.now - look.remoteAt < REMOTE_MS) return true
        val screen = look.screen ?: return look.connections > 0
        return screen.telegramSince != null || screen.busy || look.calling ||
            (screen.otherProfile && look.localAt != 0L && look.now - look.localAt < OPEN_MS)
    }
}
