package com.flowseal.tgwsproxy.core

import java.net.Inet4Address
import java.net.NetworkInterface

/**
 * The address other devices in the same network can reach this phone at, for
 * the proxy link when the proxy listens on every interface. Looks at the
 * interfaces only, so it is fine on the main thread.
 */
object LanAddress {

    class Candidate(val iface: String, val address: String, val siteLocal: Boolean)

    fun find(): String? = runCatching {
        val all = ArrayList<Candidate>()
        for (ni in NetworkInterface.getNetworkInterfaces()) {
            if (!ni.isUp || ni.isLoopback || ni.isPointToPoint) continue
            for (a in ni.inetAddresses) {
                if (a !is Inet4Address || a.isLoopbackAddress || a.isLinkLocalAddress) continue
                all.add(Candidate(ni.name, a.hostAddress ?: continue, a.isSiteLocalAddress))
            }
        }
        best(all)
    }.getOrNull()

    /** Wi-Fi, hotspot and cable before anything else; the mobile network's address is useless to others. */
    internal fun best(candidates: List<Candidate>): String? = candidates
        .map { it to rank(it) }
        .filter { it.second > 0 }
        .maxByOrNull { it.second }
        ?.first?.address

    private val LOCAL = listOf("wlan", "swlan", "ap", "softap", "eth", "rndis", "usb", "bt-pan")
    private val MOBILE = listOf("rmnet", "ccmni", "pdp", "clat", "v4-", "tun", "ppp", "dummy")

    private fun rank(c: Candidate): Int {
        val name = c.iface.lowercase()
        if (MOBILE.any { name.startsWith(it) }) return 0
        return (if (LOCAL.any { name.startsWith(it) }) 2 else 0) + (if (c.siteLocal) 2 else 0) +
            (if (name.startsWith("wlan")) 1 else 0)
    }
}
