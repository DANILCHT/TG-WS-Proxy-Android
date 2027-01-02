package com.flowseal.tgwsproxy.auto

import android.Manifest
import android.annotation.SuppressLint
import android.app.AppOpsManager
import android.app.KeyguardManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import android.provider.Settings
import com.flowseal.tgwsproxy.core.Logger
import java.util.concurrent.ConcurrentHashMap

/**
 * Tells whether Telegram is on the screen. For that the user has to grant the
 * app access to the usage data; there is no other way to learn about other
 * apps, except for accessibility services, which see far more than that.
 */
class TelegramWatch(context: Context) {

    companion object {
        /** How far back the first look goes. */
        private const val HISTORY_MS = 4 * 60 * 60 * 1000L

        /** Events can show up a little late, so each look starts a bit before the last one ended. */
        private const val OVERLAP_MS = 3_000L

        /** Several connections arrive at the same time. */
        private const val FRESH_MS = 250L

        private val TG_LINK = Uri.parse("tg://resolve?domain=telegram")

        fun hasAccess(context: Context): Boolean = runCatching {
            val ops = context.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
            val op = AppOpsManager.OPSTR_GET_USAGE_STATS
            val mode = if (Build.VERSION.SDK_INT >= 29) {
                ops.unsafeCheckOpNoThrow(op, Process.myUid(), context.packageName)
            } else {
                @Suppress("DEPRECATION")
                ops.checkOpNoThrow(op, Process.myUid(), context.packageName)
            }
            when (mode) {
                AppOpsManager.MODE_ALLOWED -> true
                AppOpsManager.MODE_DEFAULT ->
                    context.checkCallingOrSelfPermission(Manifest.permission.PACKAGE_USAGE_STATS) ==
                        PackageManager.PERMISSION_GRANTED
                else -> false
            }
        }.getOrDefault(false)

        /** Opens the system's screen where the access is granted. False if there is none. */
        fun askForAccess(context: Context): Boolean {
            val list = Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)
            // Straight to this app where the system supports that.
            val own = Intent(list).setData(Uri.fromParts("package", context.packageName, null))
            return listOf(own, list).any { intent ->
                runCatching { context.startActivity(intent) }.isSuccess
            }
        }
    }

    private val app = context.applicationContext
    private val usage = app.getSystemService(USAGE_STATS) as? UsageStatsManager
    private val power = app.getSystemService(Context.POWER_SERVICE) as PowerManager
    private val keyguard = app.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
    private val known = ConcurrentHashMap<String, Boolean>()
    private val tracker = ScreenTracker(reportsStops = Build.VERSION.SDK_INT >= 29, isTelegram = ::isTelegram)

    private var last: OnScreen? = null
    private var lastAt = 0L

    /** Null when nothing can be said: no access, or the system has no data. */
    @Synchronized
    fun look(): OnScreen? {
        if (!hasAccess(app)) {
            tracker.reset()
            last = null
            return null
        }
        val now = System.currentTimeMillis()
        if (last != null && now - lastAt in 0 until FRESH_MS) return last
        if (now < tracker.lastEventAt - OVERLAP_MS) tracker.reset() // the clock was set back

        val from = if (tracker.lastEventAt != 0L) {
            tracker.lastEventAt - OVERLAP_MS
        } else {
            // Nothing that was open before the last boot still is.
            maxOf(now - HISTORY_MS, now - SystemClock.elapsedRealtime())
        }
        // The system refuses while the device has not been unlocked since the boot.
        val events = runCatching { usage?.queryEvents(from, now + 1) }
            .onFailure { Logger.d("Usage data not available: $it") }
            .getOrNull()
        if (events != null) feed(events)
        last = if (tracker.lastEventAt == 0L) null else tracker.look(now, inUse())
        lastAt = now
        return last
    }

    private fun feed(events: UsageEvents) {
        val event = UsageEvents.Event()
        while (events.hasNextEvent()) {
            events.getNextEvent(event)
            tracker.feed(event.eventType, event.packageName, event.className, event.timeStamp)
        }
    }

    private fun inUse(): Boolean = power.isInteractive && keyguard?.isKeyguardLocked != true

    /** Every Telegram client opens tg:// links, and nothing else does. */
    private fun isTelegram(pkg: String): Boolean = known.getOrPut(pkg) {
        pkg != app.packageName && (pkg.startsWith("org.telegram.messenger") || runCatching {
            app.packageManager.queryIntentActivities(
                Intent(Intent.ACTION_VIEW, TG_LINK).setPackage(pkg), 0,
            ).isNotEmpty()
        }.getOrDefault(false))
    }
}

/** The constant came with Android 5.1, the service itself with 5.0. */
@SuppressLint("InlinedApi")
private const val USAGE_STATS = Context.USAGE_STATS_SERVICE
