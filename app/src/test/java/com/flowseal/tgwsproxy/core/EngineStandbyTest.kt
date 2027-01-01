package com.flowseal.tgwsproxy.core

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.ServerSocket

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

    private fun start(cfg: ProxyConfig, active: Boolean = true, owner: ProxyEngine.Owner = object : ProxyEngine.Owner {}) =
        ProxyEngine(cfg, owner).also {
            engines.add(it)
            it.start(active)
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
        val asked = java.util.concurrent.atomic.AtomicInteger()
        var open = false
        val cfg = config()
        val engine = start(
            cfg, active = false,
            owner = object : ProxyEngine.Owner {
                override fun admit(fromThisDevice: Boolean): Boolean {
                    assertTrue(fromThisDevice)
                    asked.incrementAndGet()
                    return open
                }
            },
        )
        assertTrue(client(cfg).closedWithin(2_000))
        assertEquals(1, asked.get())
        assertEquals(ProxyEngine.Mode.STANDBY, engine.mode)
        assertEquals(0, relay.requests.size)
        assertEquals(0, Stats.connectionsActive.get())

        open = true
        assertTrue(client(cfg).ping())
        assertTrue(client(cfg).ping())
        assertEquals("asked although it was awake", 2, asked.get())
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
        val cfg = config()
        val engine = start(cfg, active = false)
        engine.stop()
        assertFalse(engine.isRunning)
        assertTrue(runCatching { client(cfg) }.isFailure)
        assertFalse(engine.resume())
    }
}
