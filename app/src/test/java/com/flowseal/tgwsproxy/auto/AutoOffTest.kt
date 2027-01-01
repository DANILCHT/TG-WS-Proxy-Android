package com.flowseal.tgwsproxy.auto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class AutoOffTest {

    private companion object {
        const val WALL = 1_700_000_000_000L
        const val DELAY = 15_000L
        val CLOSED = OnScreen()
        val OPEN = OnScreen(telegramSince = WALL)
    }

    /** Looks every two seconds like the service does, until the proxy goes off; the time of that or null. */
    private fun AutoOff.run(
        from: Long,
        to: Long,
        delayMs: Long = DELAY,
        look: (Long) -> AutoOff.Look,
    ): Long? = (from..to step 2_000L).firstOrNull { isTime(look(it), delayMs) }

    private fun look(
        now: Long,
        screen: OnScreen?,
        connections: Int = 3,
        bytes: Long = 0,
        localAt: Long = 0,
        remoteAt: Long = 0,
        calling: Boolean = false,
    ) = AutoOff.Look(now, screen, connections, bytes, localAt, remoteAt, calling)

    @Test
    fun goesOffSomeTimeAfterTelegramWasLeft() {
        val off = AutoOff(opened = true, since = WALL)
        assertNull(off.run(0, 600_000) { look(it, OPEN) })
        assertEquals(615_000L, off.run(600_000, 700_000) { look(it, CLOSED) }!! - 1_000)
    }

    @Test
    fun atOnceMeansAtOnce() {
        val off = AutoOff(opened = true, since = WALL)
        assertNull(off.run(0, 10_000) { look(it, OPEN) })
        assertEquals(12_000L, off.run(12_000, 60_000, delayMs = 0) { look(it, CLOSED) })
    }

    @Test
    fun comingBackInTimeStartsTheDelayAnew() {
        val off = AutoOff(opened = true, since = WALL)
        assertNull(off.run(0, 12_000) { look(it, CLOSED) })
        assertNull(off.run(14_000, 20_000) { look(it, OPEN) })
        assertNull(off.run(22_000, 35_000) { look(it, CLOSED) })
        assertEquals(38_000L, off.run(36_000, 60_000) { look(it, CLOSED) })
    }

    /** Somebody who switches the proxy on first and then opens Telegram. */
    @Test
    fun switchedOnByHandItWaitsForTelegram() {
        val off = AutoOff(opened = false, since = WALL)
        assertNull(off.run(0, 3_600_000) { look(it, CLOSED) })
        // Even a visit that started and ended between two looks counts.
        val visited = OnScreen(telegramLeftAt = WALL + 3_601_000)
        assertEquals(3_618_000L, off.run(3_602_000, 3_700_000) { look(it, visited) })
    }

    @Test
    fun aVisitBeforeTheStartDoesNotCount() {
        val off = AutoOff(opened = false, since = WALL)
        assertNull(off.run(0, 600_000) { look(it, OnScreen(telegramLeftAt = WALL - 1_000)) })
    }

    @Test
    fun callsAndMusicGoOn() {
        val off = AutoOff(opened = true, since = WALL)
        assertNull(off.run(0, 600_000) { look(it, OnScreen(busy = true)) })
        assertNull(off.run(602_000, 900_000) { look(it, CLOSED, calling = true) })
        assertEquals(918_000L, off.run(902_000, 1_000_000) { look(it, CLOSED) })
    }

    @Test
    fun aFileIsSentToTheEnd() {
        val off = AutoOff(opened = true, since = WALL)
        // 100 KB between two looks until the 60th second, then only keepalives.
        val end = off.run(0, 200_000) { look(it, CLOSED, bytes = minOf(it, 60_000L) * 50 + it / 100) }
        assertEquals(66_000L, end)
    }

    @Test
    fun anotherDeviceKeepsTheProxyOn() {
        val off = AutoOff(opened = true, since = WALL)
        assertNull(off.run(0, 600_000) { look(it, CLOSED, remoteAt = it + 1 - it % 20_000) })
        val last = 600_000L
        val end = off.run(602_000, 1_000_000) { look(it, CLOSED, remoteAt = last) }
        assertEquals(736_000L, end)
    }

    @Test
    fun withoutUsageDataTheConnectionsDecide() {
        val off = AutoOff(opened = true, since = WALL)
        assertNull(off.run(0, 600_000) { look(it, null, connections = 1) })
        // Longer than asked for: between two networks Telegram has no connections either.
        assertEquals(612_000L, off.run(602_000, 700_000, delayMs = 0) { look(it, null, connections = 0) })
    }

    @Test
    fun aClonedTelegramIsKnownByItsTraffic() {
        val off = AutoOff(opened = true, since = WALL)
        val clone = OnScreen(otherProfile = true)
        assertNull(off.run(0, 300_000) { look(it, clone, localAt = it + 1 - it % 20_000) })
        // Another app of that profile: nothing comes from Telegram any more. 45 s of
        // silence mean that it was left, and the delay starts only then.
        assertEquals(362_000L, off.run(302_000, 500_000) { look(it, clone, localAt = 300_000L) })
    }
}
