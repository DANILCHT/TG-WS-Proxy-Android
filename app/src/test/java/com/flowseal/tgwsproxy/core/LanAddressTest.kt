package com.flowseal.tgwsproxy.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class LanAddressTest {

    private fun c(iface: String, address: String, local: Boolean = true) =
        LanAddress.Candidate(iface, address, local)

    @Test
    fun wifiWinsOverMobileData() {
        assertEquals(
            "192.168.1.7",
            LanAddress.best(listOf(c("rmnet_data0", "10.20.30.40"), c("wlan0", "192.168.1.7"))),
        )
    }

    @Test
    fun theHotspotIsALocalNetworkToo() {
        assertEquals(
            "192.168.43.1",
            LanAddress.best(listOf(c("rmnet0", "100.64.1.1", false), c("ap0", "192.168.43.1"))),
        )
    }

    @Test
    fun nobodyElseCanReachThePhoneOverMobileDataOrAVpn() {
        assertNull(LanAddress.best(listOf(c("rmnet_data1", "10.1.2.3"), c("tun0", "10.8.0.2"), c("v4-rmnet0", "192.0.0.4", false))))
        assertNull(LanAddress.best(emptyList()))
    }
}
