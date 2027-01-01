package com.flowseal.tgwsproxy.auto

import com.flowseal.tgwsproxy.auto.ScreenTracker.Companion.PAUSED
import com.flowseal.tgwsproxy.auto.ScreenTracker.Companion.RESUMED
import com.flowseal.tgwsproxy.auto.ScreenTracker.Companion.SERVICE_STARTED
import com.flowseal.tgwsproxy.auto.ScreenTracker.Companion.SERVICE_STOPPED
import com.flowseal.tgwsproxy.auto.ScreenTracker.Companion.SHUTDOWN
import com.flowseal.tgwsproxy.auto.ScreenTracker.Companion.STOPPED
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ScreenTrackerTest {

    private companion object {
        const val TG = "org.telegram.messenger"
        const val HOME = "com.android.launcher"
    }

    private class Event(val type: Int, val pkg: String, val cls: String, val at: Long)

    private fun tracker(reportsStops: Boolean = true) = ScreenTracker(reportsStops) { it == TG }

    private fun ScreenTracker.feed(vararg events: Event) = events.forEach { feed(it.type, it.pkg, it.cls, it.at) }

    private fun ScreenTracker.look(now: Long) = look(now, inUse = true)

    private fun tg(type: Int, at: Long, cls: String = "LaunchActivity") = Event(type, TG, cls, at)
    private fun home(type: Int, at: Long) = Event(type, HOME, "Launcher", at)

    @Test
    fun openingAndLeavingTelegram() {
        val t = tracker()
        t.feed(home(RESUMED, 1_000))
        assertNull(t.look(2_000).telegramSince)

        t.feed(home(PAUSED, 5_000), tg(RESUMED, 5_100), home(STOPPED, 5_600))
        assertEquals(5_100L, t.look(6_000).telegramSince)
        assertNull(t.look(6_000).telegramLeftAt)

        t.feed(tg(PAUSED, 9_000), home(RESUMED, 9_100), tg(STOPPED, 9_500))
        assertNull(t.look(10_000).telegramSince)
        assertEquals(9_500L, t.look(10_000).telegramLeftAt)
    }

    /** A dialog, the other half of a split screen, a small video: still to be seen. */
    @Test
    fun aPausedTelegramIsStillOnTheScreen() {
        val t = tracker()
        t.feed(tg(RESUMED, 1_000), tg(PAUSED, 2_000), Event(RESUMED, "other", "Dialog", 2_100))
        assertEquals(1_000L, t.look(60_000).telegramSince)
    }

    /** Before Android 10 there is no telling the two apart. */
    @Test
    fun olderAndroidKnowsOnlyThePause() {
        val t = tracker(reportsStops = false)
        t.feed(tg(RESUMED, 1_000), tg(PAUSED, 2_000), home(RESUMED, 2_100))
        assertNull(t.look(3_000).telegramSince)
        assertEquals(2_000L, t.look(3_000).telegramLeftAt)
    }

    @Test
    fun goingFromOneScreenOfTelegramToAnotherIsNotLeaving() {
        val t = tracker()
        t.feed(
            tg(RESUMED, 1_000),
            tg(PAUSED, 2_000), tg(RESUMED, 2_050, "ExternalActionActivity"), tg(STOPPED, 2_500),
        )
        assertEquals(1_000L, t.look(3_000).telegramSince)
        t.feed(tg(PAUSED, 4_000, "ExternalActionActivity"), tg(STOPPED, 4_300, "ExternalActionActivity"))
        assertNull(t.look(5_000).telegramSince)
    }

    /** The events do not tell two activities of the same class apart. */
    @Test
    fun anotherActivityOfTheSameClassIsNotLeavingEither() {
        val t = tracker()
        t.feed(tg(RESUMED, 1_000), tg(PAUSED, 2_000), tg(RESUMED, 2_050), tg(STOPPED, 2_600))
        assertEquals(1_000L, t.look(3_000).telegramSince)
        t.feed(tg(PAUSED, 20_000), tg(STOPPED, 20_400))
        assertNull(t.look(21_000).telegramSince)
    }

    @Test
    fun aCrashIsReportedAsAStopOnly() {
        val t = tracker()
        t.feed(tg(RESUMED, 1_000), tg(STOPPED, 30_000))
        assertNull(t.look(31_000).telegramSince)
        assertEquals(30_000L, t.look(31_000).telegramLeftAt)
    }

    /** Each look at the system's list overlaps with the one before. */
    @Test
    fun theSameEventsAgainChangeNothing() {
        val t = tracker()
        val visit = arrayOf(
            home(PAUSED, 4_900), tg(RESUMED, 5_000), home(STOPPED, 5_400),
            tg(PAUSED, 6_000), home(RESUMED, 6_050), tg(STOPPED, 6_500), home(PAUSED, 7_000), tg(RESUMED, 7_050),
        )
        t.feed(*visit)
        val first = t.look(8_000)
        for (from in visit.indices) {
            t.feed(*visit.copyOfRange(from, visit.size))
            val again = t.look(8_000)
            assertEquals("from $from", first.telegramSince, again.telegramSince)
            assertEquals("from $from", first.telegramLeftAt, again.telegramLeftAt)
        }
    }

    @Test
    fun aRebootClosesEverything() {
        val t = tracker()
        t.feed(tg(RESUMED, 1_000), tg(SERVICE_STARTED, 2_000, "org.telegram.messenger.voip.VoIPService"))
        t.feed(Event(SHUTDOWN, "android", "", 3_000))
        val look = t.look(4_000)
        assertNull(look.telegramSince)
        assertEquals(3_000L, look.telegramLeftAt)
        assertFalse(look.busy)
    }

    @Test
    fun callsMusicAndTransfersNeedTheNetwork() {
        for (name in listOf(
            "voip.VoIPService", "MusicPlayerService", "VideoEncodingService", "LocationSharingService",
            "ImportingService", "UploadStoriesService",
        )) {
            val t = tracker()
            val cls = "org.telegram.messenger.$name"
            t.feed(tg(SERVICE_STARTED, 1_000, cls))
            assertTrue(name, t.look(600_000).busy)
            t.feed(tg(SERVICE_STOPPED, 700_000, cls))
            assertFalse(name, t.look(700_001).busy)
        }
    }

    @Test
    fun servicesThatSayNothingAreIgnored() {
        val t = tracker()
        // Clients without Google services keep these two running all the time.
        t.feed(
            tg(SERVICE_STARTED, 1_000, "org.telegram.messenger.NotificationsService"),
            tg(SERVICE_STARTED, 1_000, "org.telegram.messenger.KeepAliveService"),
            Event(SERVICE_STARTED, "com.spotify", "com.spotify.MusicService", 1_000),
        )
        assertFalse(t.look(2_000).busy)
    }

    /** Apps of a work profile or a clone do not show up in the events at all. */
    @Test
    fun aScreenWithoutAnyAppBelongsToAnotherProfile() {
        val t = tracker()
        t.feed(home(RESUMED, 1_000), home(PAUSED, 5_000), home(STOPPED, 5_300))
        assertFalse("just switching between two apps", t.look(5_500).otherProfile)
        assertTrue(t.look(8_000).otherProfile)
        assertFalse("the screen is off", t.look(8_000, inUse = false).otherProfile)
        t.feed(home(RESUMED, 9_000))
        assertFalse(t.look(12_000).otherProfile)
    }
}
