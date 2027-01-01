package com.flowseal.tgwsproxy.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RouteMemoryTest {

    private var now = 1_000_000L
    private val memory = RouteMemory { now }

    private fun silent(route: Route, dc: String = "2", tolerated: Int = 0): Long {
        now += 1_000
        return memory.silent(dc, route, startedAt = now - 500, tolerated = tolerated)
    }

    @Test
    fun theRouteThatAnsweredLeadsForAWhile() {
        memory.answered("2", Route.CF)
        assertEquals(Route.CF, memory.preferred("2"))
        assertNull(memory.preferred("4"))
        now += RouteMemory.PREFERENCE_TTL_MS + 1
        assertNull(memory.preferred("2"))
    }

    @Test
    fun aPooledConnectionStandsForTheDirectRoute() {
        memory.answered("2", Route.POOL)
        assertEquals(Route.DIRECT, memory.preferred("2"))
        silent(Route.POOL)
        assertTrue(memory.isDead("2", Route.DIRECT))
        assertNull(memory.preferred("2"))
    }

    @Test
    fun silenceCostsMoreEachTime() {
        assertEquals(RouteMemory.PENALTY_MS, silent(Route.DIRECT))
        now += RouteMemory.PENALTY_MS + 1
        assertFalse(memory.isDead("2", Route.DIRECT))
        assertEquals(RouteMemory.PENALTY_MS * 2, silent(Route.DIRECT))
        repeat(20) { silent(Route.DIRECT) }
        assertEquals(RouteMemory.MAX_PENALTY_MS, silent(Route.DIRECT))
    }

    @Test
    fun connectionsThatFailTogetherCountOnce() {
        val started = now
        now += 9_000
        assertEquals(RouteMemory.PENALTY_MS, memory.silent("2", Route.DIRECT, started))
        now += 200
        assertEquals(RouteMemory.PENALTY_MS - 200, memory.silent("2", Route.DIRECT, started + 50))
        now = started + 9_000 + RouteMemory.PENALTY_MS + 1
        assertFalse(memory.isDead("2", Route.DIRECT))
    }

    @Test
    fun routesWithManyServersGetMoreChances() {
        assertEquals(0L, silent(Route.CF, tolerated = 2))
        assertEquals(0L, silent(Route.CF, tolerated = 2))
        assertFalse(memory.isDead("2", Route.CF))
        assertEquals(RouteMemory.PENALTY_MS, silent(Route.CF, tolerated = 2))
        assertTrue(memory.isDead("2", Route.CF))
    }

    @Test
    fun anAnswerEndsThePenaltyButIsNotProof() {
        silent(Route.DIRECT)
        memory.answered("2", Route.DIRECT)
        assertFalse(memory.isDead("2", Route.DIRECT))
        // It happened before, so the next time costs more...
        assertEquals(RouteMemory.PENALTY_MS * 2, silent(Route.DIRECT))
        // ...until the route has carried real data.
        memory.proved("2", Route.DIRECT)
        assertEquals(RouteMemory.PENALTY_MS, silent(Route.DIRECT))
    }

    @Test
    fun aTestDoesNotRehabilitateARouteThatKeepsFailing() {
        silent(Route.DIRECT)
        assertTrue(memory.recovered("2", Route.DIRECT))
        assertEquals(Route.DIRECT, memory.preferred("2"))
        repeat(RouteMemory.MAX_RECOVERIES) { silent(Route.DIRECT) }
        assertFalse(memory.recovered("2", Route.DIRECT))
        assertTrue(memory.isDead("2", Route.DIRECT))
    }

    @Test
    fun deadRoutesAreOrderedByWhenTheyComeBack() {
        silent(Route.DIRECT)
        silent(Route.DIRECT)
        silent(Route.RELAY)
        silent(Route.RELAY, dc = "4")
        assertEquals(listOf(Route.RELAY, Route.DIRECT), memory.dead("2"))
    }

    @Test
    fun aSilentSessionCastsDoubtOnEverythingUnproven() {
        assertFalse(memory.doubtful("2"))
        memory.answered("4", Route.CF)
        silent(Route.DIRECT)
        assertTrue(memory.doubtful("2"))
        assertTrue(memory.doubtful("5"))
        assertFalse("DC4 has a route that answers", memory.doubtful("4"))
        assertEquals(Route.CF, memory.latestWin())

        memory.answered("2", Route.CF)
        assertFalse(memory.doubtful("2"))
        now += RouteMemory.TROUBLE_TTL_MS + 1
        assertFalse(memory.doubtful("5"))
    }

    @Test
    fun aSessionThatBreaksDownTakesItsRoutesGoodNameAway() {
        memory.answered("2", Route.DIRECT)
        memory.trouble("2")
        assertNull(memory.preferred("2"))
        assertTrue(memory.doubtful("2"))
        // But the route is not put behind the others: it did work.
        assertFalse(memory.isDead("2", Route.DIRECT))
    }
}
