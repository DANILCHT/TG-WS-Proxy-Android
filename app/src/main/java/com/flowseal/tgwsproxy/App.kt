package com.flowseal.tgwsproxy

import android.app.Application
import com.flowseal.tgwsproxy.core.Logger
import com.flowseal.tgwsproxy.core.NetworkBinder
import com.flowseal.tgwsproxy.core.Settings

/** The process starts for the service, the jobs and the tile too, not only for the screen. */
class App : Application() {
    override fun onCreate() {
        super.onCreate()
        Logger.verbose = Settings.get(this).verbose
        NetworkBinder.init(this)
    }
}
