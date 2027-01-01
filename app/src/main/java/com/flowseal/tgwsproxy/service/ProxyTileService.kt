package com.flowseal.tgwsproxy.service

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.annotation.RequiresApi
import com.flowseal.tgwsproxy.R
import com.flowseal.tgwsproxy.service.ProxyController.Phase
import com.flowseal.tgwsproxy.ui.MainActivity

/** A button in the quick settings that switches the proxy on and off. */
@RequiresApi(24)
class ProxyTileService : TileService() {

    private val onState: (ProxyController.State) -> Unit = ::show

    override fun onStartListening() {
        super.onStartListening()
        ProxyController.get(this).observe(onState)
    }

    override fun onStopListening() {
        ProxyController.get(this).forget(onState)
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        val proxy = ProxyController.get(this)
        when (proxy.state.phase) {
            Phase.ACTIVE, Phase.STARTING -> proxy.stop()
            Phase.STANDBY, Phase.STOPPED -> if (!ProxyService.start(this)) openApp()
        }
    }

    private fun openApp() {
        val intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        runCatching {
            if (Build.VERSION.SDK_INT >= 34) {
                startActivityAndCollapse(PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE))
            } else {
                @Suppress("DEPRECATION", "StartActivityAndCollapseDeprecated")
                startActivityAndCollapse(intent)
            }
        }
    }

    private fun show(state: ProxyController.State) {
        val tile = qsTile ?: return
        val on = state.phase == Phase.ACTIVE || state.phase == Phase.STARTING
        tile.state = if (on) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = getString(R.string.tile_label)
        if (Build.VERSION.SDK_INT >= 29) {
            tile.subtitle = getString(
                when (state.phase) {
                    Phase.ACTIVE -> R.string.status_running
                    Phase.STARTING -> R.string.status_starting
                    Phase.STANDBY -> R.string.status_standby
                    Phase.STOPPED -> R.string.status_stopped
                }
            )
        }
        tile.updateTile()
    }
}
