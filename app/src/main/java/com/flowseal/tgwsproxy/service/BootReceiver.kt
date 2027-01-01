package com.flowseal.tgwsproxy.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.flowseal.tgwsproxy.core.Logger
import com.flowseal.tgwsproxy.core.Settings
import com.flowseal.tgwsproxy.core.UpdateInstaller

/**
 * Starts the proxy after a reboot, or lets it wait for Telegram, depending on
 * the settings. Also brings it back after the app updated itself: the update
 * kills the old process.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val settings = Settings.get(context)
        when (intent.action) {
            Intent.ACTION_BOOT_COMPLETED -> {
                UpdateJobService.schedule(context)
                val onlyWithTelegram = settings.autoOn && settings.autoOff
                when {
                    settings.autostart && !onlyWithTelegram -> {
                        Logger.i("Boot completed, starting the proxy")
                        ProxyService.start(context)
                    }

                    settings.autoOn -> {
                        Logger.i("Boot completed, waiting for Telegram")
                        ProxyService.waitForTelegram(context)
                    }

                    // It was running when the phone went down, but that is over now.
                    else -> settings.wasRunning = false
                }
            }

            Intent.ACTION_MY_PACKAGE_REPLACED -> {
                UpdateInstaller.clearCache(context)
                UpdateJobService.schedule(context)
                if (!settings.wasRunning) return
                Logger.i("App updated, restarting the proxy")
                ProxyService.restore(context)
            }
        }
    }
}
