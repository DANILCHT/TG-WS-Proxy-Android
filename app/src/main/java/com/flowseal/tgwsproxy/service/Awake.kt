package com.flowseal.tgwsproxy.service

import android.annotation.SuppressLint
import android.content.Context
import android.net.wifi.WifiManager
import android.os.Handler
import android.os.PowerManager
import android.os.SystemClock
import com.flowseal.tgwsproxy.core.Logger

/**
 * Keeps the processor and the Wi-Fi at work while data moves. In between the
 * phone may sleep: whatever arrives wakes it up by itself.
 */
class Awake(context: Context, private val handler: Handler) {

    private companion object {
        /** Long enough for the answer to a request. */
        const val LINGER_MS = 6_000L
    }

    private val app = context.applicationContext

    private val processor: PowerManager.WakeLock? = runCatching {
        (app.getSystemService(Context.POWER_SERVICE) as PowerManager)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "TgWsProxy:proxy")
            .apply { setReferenceCounted(false) }
    }.getOrNull()

    private val wifi: WifiManager.WifiLock? = runCatching {
        @Suppress("DEPRECATION")
        (app.getSystemService(Context.WIFI_SERVICE) as WifiManager)
            .createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "TgWsProxy:wifi")
            .apply { setReferenceCounted(false) }
    }.getOrNull()

    @Volatile
    private var held = false

    @Volatile
    private var movedAt = 0L

    /** The user wants the phone awake all the time the proxy is on. */
    private var always = false

    private val check = object : Runnable {
        override fun run() {
            val left = movedAt + LINGER_MS - SystemClock.elapsedRealtime()
            synchronized(this@Awake) {
                when {
                    !held || always -> Unit
                    left > 0 -> handler.postDelayed(this, left)
                    else -> release()
                }
            }
        }
    }

    /** Data moves. Called often and from any thread. */
    fun dataMoved() {
        movedAt = SystemClock.elapsedRealtime()
        if (!held) synchronized(this) { hold() }
    }

    /** The proxy is on, or its settings have changed. */
    @Synchronized
    fun proxyOn(keepAwake: Boolean) {
        always = keepAwake
        if (keepAwake) hold() else if (held) recheck()
    }

    /** The proxy is off. */
    @Synchronized
    fun proxyOff() {
        always = false
        release()
    }

    // No timeout on purpose: [check] or [proxyOff] let go of it.
    @SuppressLint("WakelockTimeout")
    private fun hold() {
        if (held) return
        held = true
        runCatching { processor?.acquire() }.onFailure { Logger.d("No wake lock: $it") }
        runCatching { wifi?.acquire() }.onFailure { Logger.d("No Wi-Fi lock: $it") }
        recheck()
    }

    private fun recheck() {
        handler.removeCallbacks(check)
        handler.postDelayed(check, LINGER_MS)
    }

    private fun release() {
        handler.removeCallbacks(check)
        if (!held) return
        held = false
        runCatching { processor?.release() }
        runCatching { wifi?.release() }
    }
}
