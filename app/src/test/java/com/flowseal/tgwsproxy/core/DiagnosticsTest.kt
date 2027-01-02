package com.flowseal.tgwsproxy.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The advice must fit what was checked and what is switched on already. */
class DiagnosticsTest {

    private fun advice(
        tcp: Boolean = true,
        fronted: Boolean = false,
        relay: Boolean = false,
        whitelist: Boolean = false,
        directTried: Boolean = true,
        relayFirst: Boolean = false,
        frontingFirst: Boolean = false,
        tlsSplit: Boolean = false,
        russian: Boolean = false,
    ) = Diagnostics.buildRecommendation(
        Diagnostics.Outcome(
            tcpOk = tcp, directOk = false, frontedOk = fronted,
            relayConfigured = relay, relayOk = relay, cfOk = false,
            whitelistSuspected = whitelist, directTried = directTried,
            relayFirst = relayFirst, frontingFirst = frontingFirst, tlsSplit = tlsSplit,
        ),
        russian,
    )

    @Test
    fun aWorkingRelayShouldGoFirst() {
        assertTrue(advice(relay = true).contains("enable \"Relay first\""))
        assertTrue(advice(relay = true, russian = true).contains("включите «Relay в приоритете»"))
    }

    @Test
    fun nothingIsRecommendedThatIsSwitchedOnAlready() {
        assertTrue(advice(relay = true, relayFirst = true).contains("nothing to change"))
        assertTrue(advice(fronted = true, frontingFirst = true).contains("nothing to change"))
        assertFalse(advice(tlsSplit = true).contains("enable"))
    }

    @Test
    fun theDirectRouteIsNotCalledBlockedWithoutACheck() {
        val text = advice(tcp = false, relay = true, directTried = false)
        assertFalse(text, text.contains("blocked"))
        assertTrue(text, text.contains("no DC addresses"))
    }

    @Test
    fun whitelistsNeedARelay() {
        assertTrue(advice(tcp = false, whitelist = true).contains("relay"))
    }
}
