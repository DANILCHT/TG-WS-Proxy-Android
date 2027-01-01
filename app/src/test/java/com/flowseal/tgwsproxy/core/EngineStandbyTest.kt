package com.flowseal.tgwsproxy.core

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.ServerSocket
import java.util.concurrent.atomic.AtomicInteger

/** An engine that waits for Telegram and goes back to waiting when it is done. */
class EngineStandbyTest {

    private val relay = FakeRelay()
    private val engines = ArrayList<ProxyEngine>()
    private val clients = ArrayList<FakeTelegram>()

    @Before
    fun setUp() = CfModes.reset()

    @After
    fun tearDown() {
        clients.forEach { it.close() }
        engines.forEach { it.stop() }
        relay.close()
    }

    private fun config(pool: Int = 0) = ProxyConfig().apply {
        port = ServerSocket(0).use { it.localPort }
        dcRedirects = emptyMap()
        fallbackCfproxy = false
        relays = listOf(relay.url)
        relayFirst = true
        poolSize = pool
    }

    private fun start(
        cfg: ProxyConfig,
        active: Boolean = true,
        holdMs: Long = 5_000,
        owner: ProxyEngine.Owner = object : ProxyEngine.Owner {},
    ) = ProxyEngine(cfg, owner, holdMs).also {
        engines.add(it)
        it.start(active)
    }

    /** Lets a connection wake the proxy only while [open] is on. */
    private class Doorkeeper : ProxyEngine.Owner {
        @Volatile
        var open = false
        val arrivals = AtomicInteger()
        val questions = AtomicInteger()

        override fun admit(fromThisDevice: Boolean, arrival: Boolean): Boolean {
            assertTrue(fromThisDevice)
            questions.incrementAndGet()
            if (arrival) arrivals.incrementAndGet()
            return open
        }
    }

    private fun client(cfg: ProxyConfig) = FakeTelegram(cfg.port, cfg.secret).also { clients.add(it) }

    @Test
    fun standbyOpensNothingUntilTelegramConnects() {
        val cfg = config(pool = 2)
        val engine = start(cfg, active = false)
        Thread.sleep(400)
        assertEquals(ProxyEngine.Mode.STANDBY, engine.mode)
        assertEquals(0, relay.requests.size)

        assertTrue("the first connection did not get through", client(cfg).ping())
        assertEquals(ProxyEngine.Mode.ACTIVE, engine.mode)
    }

    @Test
    fun theOwnerDecidesWhoWakesTheProxy() {
        val door = Doorkeeper()
        val cfg = config()
        val engine = start(cfg, active = false, holdMs = 700, owner = door)
        assertTrue(client(cfg).closedWithin(3_000))
        assertEquals(1, door.arrivals.get())
        assertEquals(ProxyEngine.Mode.STANDBY, engine.mode)
        assertEquals(0, relay.requests.size)
        assertEquals(0, Stats.connectionsActive.get())

        door.open = true
        assertTrue(client(cfg).ping())
        val asked = door.questions.get()
        assertTrue(client(cfg).ping())
        assertEquals("asked although it was awake", asked, door.questions.get())
    }

    /** Telegram starts to connect a moment before it shows up on the screen. */
    @Test
    fun aWaitingConnectionIsServedAsSoonAsTheOwnerAgrees() {
        val door = Doorkeeper()
        val cfg = config()
        val engine = start(cfg, active = false, holdMs = 20_000, owner = door)
        val tg = client(cfg)
        assertTrue(eventually { door.arrivals.get() == 1 })
        assertEquals(ProxyEngine.Mode.STANDBY, engine.mode)

        door.open = true
        assertTrue("the waiting connection was forgotten", tg.ping())
        assertEquals(1, door.arrivals.get())
    }

    @Test
    fun aWaitingConnectionIsServedWhenSomethingElseWakesTheProxy() {
        val door = Doorkeeper()
        val cfg = config()
        val engine = start(cfg, active = false, holdMs = 20_000, owner = door)
        val tg = client(cfg)
        // By then the pause between the questions is so long that it would be noticed.
        assertTrue(eventually(8_000) { door.questions.get() >= 6 })

        val started = System.nanoTime()
        assertTrue(engine.resume())
        assertTrue(tg.ping())
        val ms = (System.nanoTime() - started) / 1_000_000
        assertTrue("took $ms ms", ms < 1_000)
    }

    @Test
    fun stopHangsUpOnWaitingConnections() {
        val door = Doorkeeper()
        val cfg = config()
        val engine = start(cfg, active = false, holdMs = 20_000, owner = door)
        val tg = client(cfg)
        assertTrue(eventually { door.arrivals.get() == 1 })
        engine.stop()
        assertTrue(tg.closedWithin(2_000))
    }

    @Test
    fun aWrongSecretDoesNotWakeTheProxy() {
        val cfg = config()
        val engine = start(cfg, active = false)
        val tg = FakeTelegram(cfg.port, "00".repeat(16), 2, 1_000).also { clients.add(it) }
        runCatching { tg.ping() }
        assertEquals(ProxyEngine.Mode.STANDBY, engine.mode)
    }

    @Test
    fun suspendHangsUpAndTheNextConnectionWakesItAgain() {
        val cfg = config(pool = 2)
        val engine = start(cfg)
        val tg = client(cfg)
        assertTrue(tg.ping())

        engine.suspend()
        assertEquals(ProxyEngine.Mode.STANDBY, engine.mode)
        assertTrue("the client is still connected in standby", tg.closedWithin(3_000))
        assertTrue("connections left open in standby: ${relay.open}", eventually { relay.open == 0 })
        assertTrue(eventually { Stats.connectionsActive.get() == 0L })
        val before = relay.requests.size
        Thread.sleep(400)
        assertEquals("something connects in standby", before, relay.requests.size)

        repeat(3) {
            assertTrue(client(cfg).ping())
            engine.suspend()
        }
    }

    @Test
    fun suspendAlsoEndsConnectionsThatAreStillBeingSetUp() {
        relay.upgradeDelayMs = 800
        val cfg = config()
        val engine = start(cfg)
        val tg = client(cfg)
        assertTrue(eventually { relay.requests.size == 1 })

        engine.suspend()
        assertTrue(tg.closedWithin(3_000))
        assertTrue("an upstream connection outlived the standby", eventually { relay.open == 0 })
        assertTrue(eventually { Stats.connectionsActive.get() == 0L && engine.sessionCount == 0 })
        assertEquals(0, relay.sessions.get())
    }

    @Test
    fun stopAlsoWorksInStandby() {
        // The port has to be free right away, for the next engine.
        repeat(20) {
            val cfg = config()
            val engine = start(cfg, active = false)
            engine.stop()
            assertFalse(engine.isRunning)
            assertTrue(runCatching { client(cfg) }.isFailure)
            assertFalse(engine.resume())
        }
    }
}
