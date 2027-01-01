package com.flowseal.tgwsproxy.ui

import android.os.Handler
import android.os.Looper
import android.text.format.Formatter
import androidx.appcompat.app.AppCompatActivity
import com.flowseal.tgwsproxy.R
import com.flowseal.tgwsproxy.core.Logger
import com.flowseal.tgwsproxy.core.Settings
import com.flowseal.tgwsproxy.core.UpdateChecker
import com.flowseal.tgwsproxy.core.UpdateInstaller
import com.flowseal.tgwsproxy.core.UpdateManager
import java.io.IOException

/** What the main screen has to say about new versions of the app. */
class UpdateFlow(
    private val activity: AppCompatActivity,
    private val dialogs: Dialogs,
    private val say: (String) -> Unit,
) {

    private val settings = Settings.get(activity)
    private val handler = Handler(Looper.getMainLooper())

    private fun background(name: String, work: () -> Unit) =
        Thread(work, name).apply { isDaemon = true }.start()

    private fun text(id: Int, vararg args: Any) = activity.getString(id, *args)

    /**
     * Opening the app counts as a chance to check (the periodic job may be
     * deferred for hours). With auto-install on this runs silently in the
     * background; otherwise a newer version is offered in a dialog.
     */
    fun checkQuietly() {
        if (!settings.autoUpdateCheck || !UpdateManager.isDue(settings)) return
        val app = activity.applicationContext
        if (settings.autoInstallUpdates) {
            background("update-check") { UpdateManager.runScheduled(app) }
            return
        }
        val current = UpdateManager.appVersion(app)
        background("update-check") {
            val release = UpdateManager.check(app) ?: return@background
            if (UpdateChecker.normalize(release.version) == settings.skippedUpdate) return@background
            handler.post { offer(release, current) }
        }
    }

    /** By hand, so the outcome is always reported. */
    fun checkNow() {
        val app = activity.applicationContext
        val current = UpdateManager.appVersion(app)
        say(text(R.string.update_checking))
        background("update-check-manual") {
            val release = runCatching { UpdateManager.check(app) }.getOrNull()
            handler.post {
                when {
                    activity.isDestroyed -> Unit
                    release != null -> offer(release, current)
                    UpdateChecker.lastCheckFailed -> say(text(R.string.update_check_failed))
                    else -> say(text(R.string.update_none, current))
                }
            }
        }
    }

    private fun offer(release: UpdateChecker.Release, current: String) {
        val notes = UpdateChecker.excerpt(release.notes)
        val message = buildString {
            append(text(R.string.update_installed, current))
            if (release.sizeBytes > 0) append(" · ").append(Formatter.formatShortFileSize(activity, release.sizeBytes))
            append("\n\n").append(text(R.string.update_signature_warning))
            if (notes.isNotEmpty()) append("\n\n").append(notes)
        }
        dialogs.show {
            setTitle(text(R.string.update_title, release.version))
            setMessage(message)
            setPositiveButton(R.string.action_update_now) { _, _ -> download(release) }
            setNeutralButton(R.string.action_skip_version) { _, _ ->
                settings.skippedUpdate = UpdateChecker.normalize(release.version)
            }
            setNegativeButton(R.string.action_later, null)
        }
    }

    private fun download(release: UpdateChecker.Release) {
        if (!UpdateInstaller.canInstall(activity)) {
            dialogs.show {
                setTitle(R.string.update_permission_title)
                setMessage(R.string.update_permission_body)
                setPositiveButton(R.string.action_grant) { _, _ -> UpdateInstaller.openInstallPermission(activity) }
                setNegativeButton(R.string.action_cancel, null)
            }
            return
        }

        val cancelled = java.util.concurrent.atomic.AtomicBoolean()
        val progress = dialogs.show {
            setTitle(text(R.string.update_title, release.version))
            setMessage(text(R.string.update_downloading, 0))
            setCancelable(false)
            setNegativeButton(R.string.action_cancel) { _, _ -> cancelled.set(true) }
        } ?: return

        val app = activity.applicationContext
        background("update-download") {
            try {
                UpdateManager.installRelease(app, release) { percent ->
                    if (cancelled.get()) throw IOException("cancelled")
                    handler.post {
                        progress.setMessage(
                            if (percent >= 100) text(R.string.update_installing)
                            else text(R.string.update_downloading, percent)
                        )
                    }
                }
                // The outcome (a confirmation screen or a restart) comes through UpdateReceiver.
                handler.postDelayed({ runCatching { progress.dismiss() } }, 1_500)
            } catch (e: Exception) {
                if (cancelled.get()) return@background
                Logger.w("Update failed: $e")
                handler.post {
                    runCatching { progress.dismiss() }
                    if (!activity.isDestroyed) {
                        say(text(R.string.update_download_failed, e.message ?: e.javaClass.simpleName))
                    }
                }
            }
        }
    }
}
