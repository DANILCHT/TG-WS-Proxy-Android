package com.flowseal.tgwsproxy.net

import android.net.Network
import java.net.Socket

/** A socket towards Telegram that remembers which network it was opened on. */
open class UpstreamSocket : Socket() {
    /** Null when unknown (Android 5, unit tests). */
    @Volatile
    var network: Network? = null
}
