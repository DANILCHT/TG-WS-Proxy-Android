package com.flowseal.tgwsproxy.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HealthTest {

    private fun dead(s: Health.Signals) = Health.judge(s) is Health.Verdict.Dead
    private fun pings(s: Health.Signals) = Health.judge(s) is Health.Verdict.Ping
    private fun fine(s: Health.Signals) = Health.judge(s) is Health.Verdict.Fine

    @Test
    fun idleSessionsAreLeftAlone() {
        assertTrue(fine(Health.Signals()))
        assertTrue(fine(Health.Signals(everAnswered = false)))
    }

    @Test
    fun aRouteThatNeverAnswersIsDeadBeforeTelegramGivesUp() {
        assertFalse(dead(Health.Signals(everAnswered = false, unansweredMs = 4_000)))
        assertTrue(dead(Health.Signals(everAnswered = false, unansweredMs = 8_500)))
    }

    @Test
    fun pongsOfARelayDoNotReplaceTelegramsAnswer() {
        assertTrue(dead(Health.Signals(everAnswered = false, unansweredMs = 1_000, waitingMs = 9_000)))
        // Its first answer is a big one that is still coming in.
        assertFalse(
            dead(Health.Signals(everAnswered = false, unansweredMs = 1_000, waitingMs = 9_000, midMessageMs = 1_000)),
        )
    }

    @Test
    fun silenceIsCheckedWithAPing() {
        assertTrue(fine(Health.Signals(unansweredMs = 3_000)))
        assertTrue(pings(Health.Signals(unansweredMs = 5_500)))
        assertTrue(fine(Health.Signals(unansweredMs = 8_000, afterPingMs = 2_500, pingsWork = true)))
        assertTrue(dead(Health.Signals(unansweredMs = 12_000, afterPingMs = 6_500, pingsWork = true)))
    }

    @Test
    fun anIdleConnectionMayTakeLongerToAnswerAPing() {
        // A ride in an elevator does not have to cost a connection that nobody waits for.
        assertTrue(fine(Health.Signals(afterPingMs = 12_000, pingsWork = true)))
        assertTrue(dead(Health.Signals(afterPingMs = 20_500, pingsWork = true)))
        // As soon as Telegram asks for something it has to work.
        assertTrue(dead(Health.Signals(unansweredMs = 1, afterPingMs = 12_000, pingsWork = true)))
    }

    @Test
    fun aServerThatIgnoresPingsIsNotBlamedForIt() {
        assertTrue(fine(Health.Signals(unansweredMs = 20_000, afterPingMs = 14_000, pingsWork = false)))
        // Unless the network has changed: then silence is what a dead connection sounds like.
        assertTrue(dead(Health.Signals(afterPingMs = 6_500, pingsWork = false, suspect = true)))
    }

    @Test
    fun afterANetworkChangeEverySessionIsPinged() {
        assertTrue(pings(Health.Signals(suspect = true)))
        assertTrue(fine(Health.Signals(suspect = true, afterPingMs = 3_000)))
    }

    @Test
    fun uploadsGetTimeForWhatIsStillInTheBuffers() {
        // 300 KB at 10 KB/s are on their way for 30 s.
        assertTrue(fine(Health.Signals(unansweredMs = 20_000, unansweredBytes = 300_000)))
        assertFalse(
            dead(Health.Signals(unansweredMs = 30_000, unansweredBytes = 300_000, afterPingMs = 20_000, pingsWork = true)),
        )
        assertTrue(
            dead(Health.Signals(unansweredMs = 50_000, unansweredBytes = 300_000, afterPingMs = 40_000, pingsWork = true)),
        )
    }

    @Test
    fun aWriteInProgressIsNotSilence() {
        assertTrue(fine(Health.Signals(writingMs = 15_000, unansweredMs = 15_000, everAnswered = false)))
        assertTrue(dead(Health.Signals(writingMs = 41_000)))
    }

    @Test
    fun aDownloadThatStopsHalfwayIsDead() {
        assertFalse(dead(Health.Signals(midMessageMs = 8_000)))
        assertTrue(dead(Health.Signals(midMessageMs = 12_500)))
    }

    @Test
    fun aLateFirstAnswerRaisesDoubtOnce() {
        assertFalse(Health.doubtful(Health.Signals(everAnswered = false, waitingMs = 2_000)))
        assertTrue(Health.doubtful(Health.Signals(everAnswered = false, waitingMs = 3_000)))
        assertFalse(Health.doubtful(Health.Signals(everAnswered = true, waitingMs = 3_000)))
        // 100 KB are on their way for a while, and a big answer is already coming in.
        assertFalse(Health.doubtful(Health.Signals(everAnswered = false, waitingMs = 9_000, unansweredBytes = 100_000)))
        assertFalse(Health.doubtful(Health.Signals(everAnswered = false, waitingMs = 9_000, midMessageMs = 500)))
    }
}
