package com.flowseal.tgwsproxy.service

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import com.flowseal.tgwsproxy.core.Logger
import com.flowseal.tgwsproxy.core.Settings

/**
 * Brings the proxy back when the system killed it. Android restarts such a
 * service by itself, but many vendors have turned that off. Without the
 * exemption from battery optimisation Android 12+ refuses to start it from
 * here; then a notification asks the user to do it.
 */
class ReviveJobService : JobService() {

    companion object {
        private const val JOB_ID = 4202

        /** The shortest period that the system allows. */
        private const val PERIOD_MS = 15 * 60 * 1000L

        private fun scheduler(context: Context) =
            context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler

        fun schedule(context: Context) {
            val js = scheduler(context) ?: return
            runCatching {
                if (js.allPendingJobs.any { it.id == JOB_ID }) return
                js.schedule(
                    JobInfo.Builder(JOB_ID, ComponentName(context, ReviveJobService::class.java))
                        .setPeriodic(PERIOD_MS)
                        .build()
                )
            }.onFailure { Logger.d("Revive job not scheduled: $it") }
        }

        fun cancel(context: Context) {
            runCatching { scheduler(context)?.cancel(JOB_ID) }
        }

        /** Starts the proxy again if nobody has stopped it. False if Android is against it. */
        fun revive(context: Context): Boolean {
            val settings = Settings.get(context)
            if (ProxyController.get(context).alive) return true
            return when {
                settings.wasRunning -> {
                    Logger.i("The proxy is gone, bringing it back")
                    ProxyService.restore(context)
                }

                // It could not start the last time.
                settings.autoOn -> ProxyService.waitForTelegram(context)
                else -> true
            }
        }

        /** The proxy cannot come back without the user. Says so once. */
        fun giveUp(context: Context) {
            cancel(context)
            ProxyNotifications(context).showKilled()
        }
    }

    override fun onStartJob(params: JobParameters): Boolean {
        if (!revive(this)) giveUp(this)
        return false
    }

    override fun onStopJob(params: JobParameters): Boolean = false
}
