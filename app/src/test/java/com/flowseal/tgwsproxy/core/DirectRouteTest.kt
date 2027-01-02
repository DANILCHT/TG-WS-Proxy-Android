package com.flowseal.tgwsproxy.core

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeNotNull
import org.junit.Before
import org.junit.Test
import java.net.ServerSocket

/**
 * The direct route and its pool against a local stand-in for Telegram's
 * WebSocket server. Needs port 443, so it is skipped where that is off limits.
 */
class DirectRouteTest {

    private var telegram: FakeRelay? = null
    private val relay = FakeRelay()
    private var engine: ProxyEngine? = null
    private val clients = ArrayList<FakeTelegram>()

    private val cfg = ProxyConfig().apply {
        port = ServerSocket(0).use { it.localPort }
        dcRedirects = mapOf(2 to "127.0.0.1")
        fallbackCfproxy = false
        relays = listOf(relay.url)
        verifyTls = false
        poolSize = 2
    }

    @Before
    fun setUp() {
        telegram = FakeRelay.onTelegramPort()
        assumeNotNull(telegram)
        engine = ProxyEngine(cfg).also { it.start() }
    }

    @After
    fun tearDown() {
        clients.forEach { it.close() }
        engine?.stop()
        telegram?.close()
        relay.close()
    }

    private fun client() = FakeTelegram(cfg.port, cfg.secret, 2, 15_000).also { clients.add(it) }

    private fun router(): Router =
        ProxyEngine::class.java.getDeclaredField("router").apply { isAccessible = true }.get(engine) as Router

    @Test
    fun theDirectRouteIsUsedAndKeptWarm() {
        val server = telegram!!
        // Two for each of DC2 and its media twin.
        assertTrue("no warm connections", eventually { server.upgrades.get() == 4 })
        repeat(5) { assertTrue(client().echo(100_000)) }
        assertTrue("the pool was not used: ${Stats.summary()}", Stats.poolHits.get() > 0)
        assertEquals(0, relay.sessions.get())
        assertTrue("the pool is not topped up", eventually { server.upgrades.get() == 9 })
    }

    /** Connections open, but nothing gets through any more: the pool must not go on handing them out. */
    @Test
    fun aFrozenDirectRouteIsLeftAndComesBack() {
        val server = telegram!!
        assertTrue(client().ping())

        server.silent = true
        val started = System.nanoTime()
        assertFalse("answered by a silent server", client().ping())
        val waited = (System.nanoTime() - started) / 1_000_000
        assertTrue("noticed after $waited ms", waited < 6_000)
        val wasted = server.sessions.get()
        val tested = relay.sessions.get()
        repeat(3) { assertTrue("no detour was taken", client().ping()) }
        assertEquals("the frozen route was used again", wasted, server.sessions.get())
        assertEquals(tested + 3, relay.sessions.get())

        // It is checked now and then, and used again as soon as it answers.
        val router = router()
        router.maintain()
        router.maintain(System.currentTimeMillis() + 16_000)
        assertTrue("the route was not checked", eventually { server.sessions.get() == wasted + 1 })
        Thread.sleep(200)
        server.silent = false
        assertTrue(client().ping())
        assertEquals(tested + 4, relay.sessions.get())

        // The check that got no answer takes a few seconds to give up.
        assertTrue(
            "the direct route never came back",
            eventually(20_000) {
                router.maintain(System.currentTimeMillis() + 120_000)
                Thread.sleep(200)
                val before = server.sessions.get()
                client().ping() && server.sessions.get() > before && relay.sessions.get() < 200
            },
        )
        val viaRelay = relay.sessions.get()
        repeat(3) { assertTrue(client().ping()) }
        assertEquals("still on the detour", viaRelay, relay.sessions.get())
    }
}
