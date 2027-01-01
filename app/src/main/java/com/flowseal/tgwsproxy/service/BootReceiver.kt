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
        val allowed = when (intent.action) {
            Intent.ACTION_BOOT_COMPLETED -> {
                UpdateJobService.schedule(context)
                afterBoot(context, Settings.get(context))
            }

            Intent.ACTION_MY_PACKAGE_REPLACED -> {
                Logger.i("App updated")
                UpdateInstaller.clearCache(context)
                UpdateJobService.schedule(context)
                ReviveJobService.revive(context)
            }

            else -> return
        }
        if (!allowed) ReviveJobService.giveUp(context)
    }

    /** False if Android does not let the proxy start. */
    private fun afterBoot(context: Context, settings: Settings): Boolean = when {
        settings.autostart && !(settings.autoOn && settings.autoOff) -> {
            Logger.i("Boot completed, starting the proxy")
            ProxyService.start(context)
        }

        settings.autoOn -> {
            Logger.i("Boot completed, waiting for Telegram")
            ProxyService.waitForTelegram(context)
        }

        else -> {
            // It was running when the phone went down, but that is over now.
            settings.wasRunning = false
            true
        }
    }
}
