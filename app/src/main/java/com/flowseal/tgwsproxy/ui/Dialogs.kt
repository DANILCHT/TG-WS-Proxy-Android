package com.flowseal.tgwsproxy.ui

import android.app.Activity
import androidx.appcompat.app.AlertDialog

/** The dialogs of a screen. They go away together with it instead of leaking. */
class Dialogs(private val activity: Activity) {

    private val open = ArrayList<AlertDialog>()

    /** Null when the screen is gone already, e.g. after a long check in the background. */
    fun show(build: AlertDialog.Builder.() -> Unit): AlertDialog? {
        if (activity.isFinishing || activity.isDestroyed) return null
        val dialog = AlertDialog.Builder(activity).apply(build).create()
        dialog.setOnDismissListener { open.remove(dialog) }
        open.add(dialog)
        dialog.show()
        return dialog
    }

    fun closeAll() {
        for (d in open.toList()) runCatching { d.dismiss() }
        open.clear()
    }
}
