package com.flowseal.tgwsproxy.service

import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.flowseal.tgwsproxy.core.Logger
import com.flowseal.tgwsproxy.core.Settings
import com.flowseal.tgwsproxy.core.UpdateManager
import com.flowseal.tgwsproxy.service.ProxyController.Phase

/**
 * Keeps the process alive while the proxy runs or waits for Telegram. The work
 * itself is done by [ProxyController].
 *
 * The proxy only listens on a local socket; it does not capture other apps'
 * traffic, so no VpnService and no extra permission prompt is needed. Telegram
 * connects to it as a normal MTProto proxy at 127.0.0.1:<port>.
 *
 * Security note: the listener is unauthenticated in the sense that anyone able
 * to reach the port can use it as a proxy — access is gated only by the MTProto
 * secret. With the default host 127.0.0.1 only apps on this device can connect.
 * Setting host to 0.0.0.0 exposes it to the whole local network.
 */
class ProxyService : Service() {

    companion object {
        const val ACTION_START = "com.flowseal.tgwsproxy.START"
        const val ACTION_RESTART = "com.flowseal.tgwsproxy.RESTART"
        const val ACTION_WAIT = "com.flowseal.tgwsproxy.WAIT"
        const val ACTION_RESTORE = "com.flowseal.tgwsproxy.RESTORE"
        const val ACTION_STOP = "com.flowseal.tgwsproxy.STOP"
        const val ACTION_DO_NOT_WAIT = "com.flowseal.tgwsproxy.DO_NOT_WAIT"

        private const val TRAFFIC_INTERVAL_MS = 5_000L
        private const val UPDATE_POLL_MS = 30 * 60 * 1000L
        private const val UPDATE_FIRST_DELAY_MS = 2 * 60 * 1000L

        /** All of these return false when Android does not let the app start a service right now. */
        fun start(context: Context) = send(context, ACTION_START)
        fun restart(context: Context) = send(context, ACTION_RESTART)
        fun waitForTelegram(context: Context) = send(context, ACTION_WAIT)
        fun restore(context: Context) = send(context, ACTION_RESTORE)

        /** The other commands only end something. */
        fun entersForeground(action: String?): Boolean = action != ACTION_STOP && action != ACTION_DO_NOT_WAIT

        private fun send(context: Context, action: String): Boolean = try {
            ContextCompat.startForegroundService(
                context, Intent(context, ProxyService::class.java).setAction(action),
            )
            true
        } catch (e: IllegalStateException) {
            // Android 12+: not from the background, unless the user allowed it.
            Logger.w("The system does not let the proxy start now: $e")
            false
        } catch (e: SecurityException) {
            Logger.w("The system does not let the proxy start at all: $e")
            false
        }
    }

    private lateinit var proxy: ProxyController
    private lateinit var settings: Settings
    private lateinit var notifications: ProxyNotifications
    private val main = Handler(Looper.getMainLooper())

    private var inForeground = false
    private var lastStartId = 0

    private val onState: (ProxyController.State) -> Unit = ::show

    private val screen = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) = countTraffic()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        proxy = ProxyController.get(this)
        settings = Settings.get(this)
        notifications = ProxyNotifications(this)
        proxy.observe(onState)
        ContextCompat.registerReceiver(
            this, screen,
            IntentFilter(Intent.ACTION_SCREEN_ON).apply { addAction(Intent.ACTION_SCREEN_OFF) },
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        UpdateJobService.schedule(this)
        main.postDelayed(updatePoll, UPDATE_FIRST_DELAY_MS)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId = startId
        // Null when the system brings the service back after it killed the process.
        val action = intent?.action ?: ACTION_RESTORE

        // First of all: the system allows only a few seconds for it.
        if (entersForeground(action) && !enterForeground()) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        when (action) {
            ACTION_START -> proxy.start()
            ACTION_RESTART -> proxy.restart()
            ACTION_WAIT -> proxy.waitForTelegram()
            // These two come from the notification, which can outlive the proxy.
            ACTION_STOP -> proxy.stop()
            ACTION_DO_NOT_WAIT -> {
                settings.autoOn = false
                proxy.quit()
            }

            else -> proxy.restore()
        }
        if (!proxy.alive) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        return START_STICKY
    }

    override fun onDestroy() {
        proxy.forget(onState)
        main.removeCallbacksAndMessages(null)
        runCatching { unregisterReceiver(screen) }
        if (proxy.alive) {
            Logger.w("The system took the service away")
            proxy.abandon()
        }
        super.onDestroy()
    }

    // --------------------------------------------------------------- foreground

    private fun enterForeground(): Boolean {
        if (inForeground) return true
        return try {
            val type = if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
            ServiceCompat.startForeground(
                this, ProxyNotifications.STATUS_ID, notifications.status(proxy.state), type,
            )
            inForeground = true
            true
        } catch (e: IllegalStateException) {
            // Android 12+, when the system itself restarts the service in the background.
            Logger.w("No foreground service possible now: $e")
            ReviveJobService.giveUp(this)
            false
        }
    }

    private fun show(state: ProxyController.State) {
        if (lastStartId == 0) return // just created, the request is yet to come
        if (state.phase == Phase.STOPPED) {
            if (proxy.alive) return // a start is on its way
            main.removeCallbacks(trafficTick)
            if (inForeground) {
                inForeground = false
                ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
                if (state.error != null && !proxy.screenOpen) notifications.showNotStarted(state.error)
            }
            stopSelf(lastStartId)
            return
        }
        if (!inForeground) return
        notifications.showStatus(state)
        countTraffic()
    }

    /** Refreshes the counters while somebody can see them. */
    private fun countTraffic() {
        main.removeCallbacks(trafficTick)
        val visible = (getSystemService(POWER_SERVICE) as PowerManager).isInteractive
        if (proxy.state.phase == Phase.ACTIVE && !settings.quietNotification && visible) {
            main.postDelayed(trafficTick, TRAFFIC_INTERVAL_MS)
        }
    }

    private val trafficTick: Runnable = object : Runnable {
        override fun run() {
            if (!inForeground || proxy.state.phase != Phase.ACTIVE) return
            notifications.refreshTraffic(proxy.state)
            main.postDelayed(this, TRAFFIC_INTERVAL_MS)
        }
    }

    // ------------------------------------------------------------------ updates

    /**
     * While the proxy runs the process is alive anyway, so it doubles as the
     * update scheduler (JobScheduler may defer jobs for a long time on some
     * ROMs). The real rate limit is in [UpdateManager.runScheduled].
     */
    private val updatePoll: Runnable = object : Runnable {
        override fun run() {
            val app = applicationContext
            Thread({
                runCatching { UpdateManager.runScheduled(app) }
                    .onFailure { Logger.d("Update poll failed: $it") }
            }, "update-poll").apply { isDaemon = true }.start()
            main.postDelayed(this, UPDATE_POLL_MS)
        }
    }
}
