package com.flowseal.tgwsproxy.auto

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class GateTest {

    private companion object {
        /** The wall clock is far ahead of the time since boot. */
        const val WALL = 1_700_000_000_000L
        val CLOSED = OnScreen(telegramLeftAt = WALL - 5_000)
    }

    private val gate = Gate()

    private fun tries(at: Long, screen: OnScreen?, remote: Boolean = false, arrival: Boolean = true) =
        gate.admit(remote, arrival, screen, wall = WALL + at, now = at)

    private fun openSince(at: Long) = OnScreen(telegramSince = WALL + at)

    @Test
    fun onlyAnOpenTelegramSwitchesTheProxyOn() {
        assertFalse("in the background", tries(0, CLOSED))
        assertTrue(tries(1_000, openSince(900)))
        assertTrue("a call in the background", tries(2_000, OnScreen(busy = true)))
        assertTrue("a cloned Telegram", tries(3_000, OnScreen(otherProfile = true)))
    }

    /** Telegram connects first and shows up on the screen a moment later. */
    @Test
    fun theSameConnectionCanBeAskedAboutAgain() {
        assertFalse(tries(0, CLOSED))
        assertFalse(tries(300, CLOSED, arrival = false))
        assertTrue(tries(750, openSince(600), arrival = false))
    }

    @Test
    fun switchedOffByHandItStaysOffUntilTheNextVisit() {
        gate.switchedOff(WALL + 10_000, 10_000)
        for (at in 10_500L..120_000L step 1_000L) assertFalse("at $at", tries(at, openSince(1_000)))
        assertFalse(tries(130_000, CLOSED))
        assertTrue(tries(140_000, openSince(139_000)))
    }

    @Test
    fun aCallDoesNotBringItBackEither() {
        gate.switchedOff(WALL + 10_000, 10_000)
        assertFalse(tries(200_000, OnScreen(busy = true)))
        gate.switchedOn()
        assertTrue(tries(201_000, OnScreen(busy = true)))
    }

    @Test
    fun withoutUsageDataAnyConnectionCounts() {
        assertTrue(tries(0, null))
    }

    /** An open Telegram goes on trying, and a pause in that means that it was closed. */
    @Test
    fun withoutUsageDataAPauseTellsTheNextVisit() {
        gate.switchedOff(WALL + 10_000, 10_000)
        for (at in 11_000L..100_000L step 5_000L) assertFalse("at $at", tries(at, null))
        assertFalse("the same connection is still waiting", tries(190_000, null, arrival = false))
        assertFalse(tries(200_000, null))
        assertTrue(tries(246_000, null))
    }

    @Test
    fun otherDevicesAreServedWhateverThisScreenShows() {
        assertTrue(tries(0, CLOSED, remote = true))
        gate.switchedOff(WALL + 10_000, 10_000)
        assertFalse(tries(11_000, null, remote = true))
        assertTrue(tries(60_000, null, remote = true))
    }

    /** Attempts of another device must not look like attempts of this one. */
    @Test
    fun eachSideHasItsOwnPauses() {
        gate.switchedOff(WALL + 10_000, 10_000)
        for (at in 11_000L..58_000L step 1_000L) assertFalse(tries(at, null, remote = true))
        assertTrue(tries(59_000, null))
    }

    @Test
    fun aClockThatWasSetBackDoesNotLockTheProxyOut() {
        gate.switchedOff(WALL + 10_000_000, 10_000)
        assertTrue(gate.admit(false, true, OnScreen(telegramSince = WALL), wall = WALL + 1_000, now = 20_000))
    }
}
