package com.flowseal.tgwsproxy.auto

/**
 * Follows the usage events of the system to tell whether Telegram is on the
 * screen. Feeding it the same events again does no harm. Knows nothing about
 * Android, so that it can be tested without it.
 */
class ScreenTracker(
    /**
     * Android 10 and later also report that an activity is no longer visible. A
     * paused one may well be: under a dialog, in a split screen or as a small
     * video. Before that the pause is all there is.
     */
    private val reportsStops: Boolean,
    private val isTelegram: (pkg: String) -> Boolean,
) {

    companion object {
        // android.app.usage.UsageEvents.Event
        const val RESUMED = 1
        const val PAUSED = 2
        const val SERVICE_STARTED = 19
        const val SERVICE_STOPPED = 20
        const val STOPPED = 23
        const val SHUTDOWN = 26
        const val STARTUP = 27

        /** Between two apps there is a moment when none of them is on the screen. */
        private const val SWITCHING_MS = 1_500L

        // One activity of an app opening another of the same class: the first
        // one is reported as stopped only after the second one was resumed.
        private const val HANDOVER_MS = 3_000L
        private const val LATE_STOP_MS = 10_000L

        private val NEEDS_NETWORK =
            Regex("voip|call|music|audio|player|location|encod|import|upload|download|stor(y|ies)|stream", RegexOption.IGNORE_CASE)

        /** Some clients keep a service for messages running all the time. */
        private val ALWAYS_THERE = Regex("notif|push|keep", RegexOption.IGNORE_CASE)
    }

    private class Activity(val telegram: Boolean) {
        var resumed = false
        var resumedAt = 0L
        var pausedAt = 0L
    }

    private val activities = HashMap<String, Activity>()

    /** Activities of Telegram on the screen. */
    private val visible = HashSet<String>()
    private var visibleSince = 0L
    private var leftAt: Long? = null

    /** Foreground services of Telegram that need the network. */
    private val services = HashSet<String>()

    /** Since when no activity of any app is resumed. */
    private var idleSince = 0L

    /** Time of the latest event so far, 0 if there was none. */
    var lastEventAt = 0L
        private set

    fun reset() {
        activities.clear()
        visible.clear()
        services.clear()
        leftAt = null
        idleSince = 0L
        lastEventAt = 0L
    }

    fun feed(type: Int, pkg: String?, cls: String?, at: Long) {
        if (at > lastEventAt) lastEventAt = at
        if (type == SHUTDOWN || type == STARTUP) {
            if (visible.isNotEmpty()) leftAt = at
            activities.clear()
            visible.clear()
            services.clear()
            idleSince = at
            return
        }
        if (pkg == null || cls == null) return
        val key = "$pkg/$cls"
        when (type) {
            RESUMED -> {
                val a = activities.getOrPut(key) { Activity(isTelegram(pkg)) }
                a.resumed = true
                a.resumedAt = at
                if (a.telegram) {
                    if (visible.isEmpty()) visibleSince = at
                    visible.add(key)
                }
            }

            PAUSED -> {
                val a = activities[key] ?: return
                a.pausedAt = at
                notResumed(a, at)
                if (!reportsStops) gone(key, at)
            }

            STOPPED -> {
                val a = activities[key] ?: return
                if (a.resumed && a.resumedAt - a.pausedAt <= HANDOVER_MS && at - a.resumedAt <= LATE_STOP_MS) return
                notResumed(a, at)
                gone(key, at)
                activities.remove(key)
            }

            SERVICE_STARTED -> {
                val name = cls.substringAfterLast('.')
                if (NEEDS_NETWORK.containsMatchIn(name) && !ALWAYS_THERE.containsMatchIn(name) && isTelegram(pkg)) {
                    services.add(key)
                }
            }

            SERVICE_STOPPED -> services.remove(key)
        }
    }

    private fun notResumed(a: Activity, at: Long) {
        if (!a.resumed) return
        a.resumed = false
        if (activities.values.none { it.resumed }) idleSince = at
    }

    private fun gone(key: String, at: Long) {
        if (visible.remove(key) && visible.isEmpty()) leftAt = at
    }

    /** [inUse]: the screen is on and unlocked. */
    fun look(now: Long, inUse: Boolean) = OnScreen(
        telegramSince = if (visible.isEmpty()) null else visibleSince,
        telegramLeftAt = leftAt,
        busy = services.isNotEmpty(),
        otherProfile = inUse && activities.values.none { it.resumed } && now - idleSince >= SWITCHING_MS,
    )
}
