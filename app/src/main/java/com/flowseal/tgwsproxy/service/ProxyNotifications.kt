package com.flowseal.tgwsproxy.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.text.format.Formatter
import androidx.core.app.NotificationCompat
import com.flowseal.tgwsproxy.R
import com.flowseal.tgwsproxy.core.Settings
import com.flowseal.tgwsproxy.core.Stats
import com.flowseal.tgwsproxy.service.ProxyController.Phase
import com.flowseal.tgwsproxy.ui.MainActivity

/** What the shade says about the proxy: its state, or why it is not running. */
class ProxyNotifications(private val context: Context) {

    companion object {
        const val STATUS_ID = 1001
        private const val PROBLEM_ID = 1003

        private const val CHANNEL = "proxy_status"
        private const val CHANNEL_QUIET = "proxy_status_quiet"
    }

    private val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
    private val settings = Settings.get(context)

    /** The counters as they were shown last. */
    private var traffic = ""

    init {
        createChannels()
    }

    /**
     * Android requires a visible notification for a foreground service, so the
     * quiet mode uses a separate IMPORTANCE_MIN channel instead: no traffic
     * updates, no action button, collapsed in the shade and hidden from the
     * lock screen. That is as close to "off" as the platform allows.
     */
    private fun createChannels() {
        if (Build.VERSION.SDK_INT < 26) return
        val channel = NotificationChannel(
            CHANNEL, text(R.string.notif_channel_name), NotificationManager.IMPORTANCE_LOW,
        )
        channel.description = text(R.string.notif_channel_desc)
        channel.setShowBadge(false)

        val quiet = NotificationChannel(
            CHANNEL_QUIET, text(R.string.notif_channel_quiet_name), NotificationManager.IMPORTANCE_MIN,
        )
        quiet.description = text(R.string.notif_channel_quiet_desc)
        quiet.setShowBadge(false)
        quiet.enableVibration(false)
        quiet.setSound(null, null)
        quiet.lockscreenVisibility = Notification.VISIBILITY_SECRET

        // An existing channel keeps what the user chose; only its name can change.
        manager.createNotificationChannels(listOf(channel, quiet))
    }

    // ------------------------------------------------------------------- the state

    fun showStatus(state: ProxyController.State) {
        if (state.phase != Phase.STARTING) manager.cancel(PROBLEM_ID)
        manager.notify(STATUS_ID, status(state))
    }

    /** Shows the counters again if they have changed. */
    fun refreshTraffic(state: ProxyController.State) {
        if (state.phase == Phase.ACTIVE && trafficText() != traffic && statusIsShown()) showStatus(state)
    }

    /** Since Android 13 the user can swipe it away, and it should not come back every few seconds. */
    private fun statusIsShown(): Boolean = Build.VERSION.SDK_INT < 33 ||
        runCatching { manager.activeNotifications.any { it.id == STATUS_ID } }.getOrDefault(true)

    fun status(state: ProxyController.State): Notification {
        val quiet = settings.quietNotification
        val builder = builder(if (quiet) CHANNEL_QUIET else CHANNEL, openApp())
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)

        val title: Int
        val detail: String
        when {
            state.error != null -> {
                title = R.string.notif_problem
                detail = state.error
                builder.addAction(0, text(R.string.action_stop), command(ProxyService.ACTION_STOP))
            }

            state.phase == Phase.STANDBY -> {
                title = R.string.notif_standby
                detail = text(R.string.detail_standby)
                builder.addAction(0, text(R.string.action_turn_on), command(ProxyService.ACTION_START))
                builder.addAction(0, text(R.string.action_do_not_wait), command(ProxyService.ACTION_DO_NOT_WAIT))
            }

            state.phase == Phase.ACTIVE -> {
                title = R.string.notif_running_quiet
                traffic = trafficText()
                detail = traffic
                builder.addAction(0, text(R.string.action_stop), command(ProxyService.ACTION_STOP))
            }

            else -> {
                title = R.string.notif_starting
                detail = text(R.string.notif_channel_desc)
            }
        }

        builder.setContentTitle(text(title))
        if (quiet) {
            if (state.error != null) builder.setContentText(detail)
            return builder
                .clearActions()
                .setPriority(NotificationCompat.PRIORITY_MIN)
                .setVisibility(NotificationCompat.VISIBILITY_SECRET)
                .build()
        }
        return builder
            .setContentText(detail)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .build()
    }

    private fun trafficText(): String = context.getString(
        R.string.notif_traffic,
        Formatter.formatShortFileSize(context, Stats.bytesUp.get()),
        Formatter.formatShortFileSize(context, Stats.bytesDown.get()),
        Stats.connectionsActive.get(),
    )

    // ------------------------------------------------------------------- problems

    /** The proxy could not start, and nobody is looking at the app, e.g. after a reboot. */
    fun showNotStarted(error: String) = showProblem(R.string.notif_not_started, error, openApp())

    /** Android killed the proxy and does not let it come back without the user. */
    fun showKilled() = showProblem(
        R.string.notif_killed, text(R.string.notif_killed_text), command(ProxyService.ACTION_RESTORE),
    )

    private fun showProblem(title: Int, detail: String, tap: PendingIntent) {
        val n = builder(CHANNEL, tap)
            .setContentTitle(text(title))
            .setContentText(detail)
            .setStyle(NotificationCompat.BigTextStyle().bigText(detail))
            .setAutoCancel(true)
            .build()
        runCatching { manager.notify(PROBLEM_ID, n) }
    }

    // ------------------------------------------------------------------------ misc

    private fun text(id: Int): String = context.getString(id)

    private fun builder(channel: String, tap: PendingIntent) = NotificationCompat.Builder(context, channel)
        .setSmallIcon(R.drawable.ic_stat_proxy)
        .setContentIntent(tap)

    private fun openApp(): PendingIntent = PendingIntent.getActivity(
        context, 0,
        Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
        pendingFlags(),
    )

    private fun command(action: String): PendingIntent {
        val intent = Intent(context, ProxyService::class.java).setAction(action)
        // The commands that start the proxy may find no service running.
        return if (Build.VERSION.SDK_INT >= 26 && ProxyService.entersForeground(action)) {
            PendingIntent.getForegroundService(context, 0, intent, pendingFlags())
        } else {
            PendingIntent.getService(context, 0, intent, pendingFlags())
        }
    }

    private fun pendingFlags(): Int = PendingIntent.FLAG_UPDATE_CURRENT or
        if (Build.VERSION.SDK_INT >= 23) PendingIntent.FLAG_IMMUTABLE else 0
}
