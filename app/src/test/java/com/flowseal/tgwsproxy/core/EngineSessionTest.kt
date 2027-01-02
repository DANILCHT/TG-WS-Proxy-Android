package com.flowseal.tgwsproxy.core

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.ServerSocket

/** The whole engine against [FakeRelay]: a Telegram client on one side, a relay on the other. */
class EngineSessionTest {

    private val relay = FakeRelay()
    private val engines = ArrayList<ProxyEngine>()
    private val clients = ArrayList<FakeTelegram>()

    @Before
    fun setUp() {
        Stats.reset()
        CfModes.reset()
    }

    @After
    fun tearDown() {
        clients.forEach { it.close() }
        engines.forEach { it.stop() }
        relay.close()
    }

    private fun freePort(): Int = ServerSocket(0).use { it.localPort }

    private fun config(vararg relays: String = arrayOf(relay.url), pool: Int = 0) = ProxyConfig().apply {
        port = freePort()
        dcRedirects = emptyMap()
        fallbackCfproxy = false
        this.relays = relays.toList()
        relayFirst = true
        poolSize = pool
    }

    private fun start(cfg: ProxyConfig) = ProxyEngine(cfg).also {
        engines.add(it)
        it.start()
    }

    private fun client(cfg: ProxyConfig, dc: Int = 2, timeoutMs: Int = 10_000) =
        FakeTelegram(cfg.port, cfg.secret, dc, timeoutMs).also { clients.add(it) }

    @Test
    fun carriesRequestsAndBulkData() {
        val cfg = config()
        start(cfg)
        val tg = client(cfg)
        assertTrue(tg.ping())
        assertTrue(tg.echo(600_000))
        assertTrue(tg.ping())
    }

    @Test
    fun stopClosesLiveSessions() {
        val cfg = config()
        val engine = start(cfg)
        val tg = client(cfg)
        assertTrue(tg.ping())

        engine.stop()

        assertTrue("the client is still connected after stop()", tg.closedWithin(3_000))
        assertTrue("the upstream socket is still open after stop()", eventually { relay.open == 0 })
    }

    @Test
    fun countersSurviveARestartWithLiveSessions() {
        val cfg = config()
        val first = start(cfg)
        val tg = client(cfg)
        assertTrue(tg.ping())
        first.stop()

        start(cfg.copy())
        tg.close()
        relay.dropAll()
        Thread.sleep(500)
        assertEquals(0, Stats.connectionsActive.get())
    }

    @Test
    fun deadPooledConnectionIsNotHandedOut() {
        relay.closeUnusedAfterMs = 300
        val cfg = config(pool = 2)
        start(cfg)
        // Warm connections are opened at start; let the server hang up on them.
        assertTrue(eventually { relay.upgrades.get() >= 2 })
        Thread.sleep(1_000)

        val tg = client(cfg)
        assertTrue("a dead pooled connection was used", tg.ping())
    }

    @Test
    fun politelyClosedPooledConnectionIsNotHandedOut() {
        relay.closeUnusedAfterMs = 300
        relay.politeClose = true
        val cfg = config(pool = 2)
        start(cfg)
        assertTrue(eventually { relay.upgrades.get() >= 2 })
        Thread.sleep(1_000)

        val tg = client(cfg)
        assertTrue("a closed pooled connection was used", tg.ping())
    }

    @Test
    fun upstreamCloseEndsTheSessionAndFreesTheSocket() {
        val cfg = config()
        start(cfg)
        val tg = client(cfg)
        assertTrue(tg.ping())
        relay.dropAll()
        assertTrue(tg.closedWithin(3_000))
        assertTrue(eventually { Stats.connectionsActive.get() == 0L })
    }

    @Test
    fun wrongSecretIsRefused() {
        val cfg = config()
        start(cfg)
        val tg = FakeTelegram(cfg.port, "00".repeat(16), 2, 2_000).also { clients.add(it) }
        assertFalse(runCatching { tg.ping() }.getOrDefault(false))
        assertTrue(Stats.connectionsBad.get() > 0)
    }

    @Test
    fun listenerComesBackAfterItDies() {
        val cfg = config()
        val engine = start(cfg)
        assertTrue(client(cfg).ping())

        // The system can kill a listening socket; the port may even stay busy for a bit.
        val field = ProxyEngine::class.java.getDeclaredField("serverSocket").apply { isAccessible = true }
        var squatter: ServerSocket? = null
        // The engine is quick to take the port back, so getting in between can take a few tries.
        assertTrue(
            eventually {
                (field.get(engine) as ServerSocket).close()
                squatter = runCatching {
                    ServerSocket(cfg.port, 1, java.net.InetAddress.getByName("127.0.0.1"))
                }.getOrNull()
                squatter != null
            },
        )
        assertTrue("the problem is not reported", eventually { engine.lastError != null })
        Thread.sleep(1_200)
        squatter!!.close()

        assertTrue(
            "the proxy never listened again",
            eventually(8_000) { runCatching { client(cfg, timeoutMs = 2_000).ping() }.getOrDefault(false) },
        )
        assertTrue(eventually { engine.lastError == null })
    }

    /** How long the client had to wait until the proxy hung up on it without an answer. */
    private fun waitUntilGivenUp(cfg: ProxyConfig, dc: Int = 2): Long {
        val started = System.nanoTime()
        assertFalse(client(cfg, dc, timeoutMs = 20_000).ping())
        return (System.nanoTime() - started) / 1_000_000
    }

    /** The usual way for Telegram to "hang": everything connects, nothing comes back. */
    @Test
    fun aRelayThatNeverAnswersIsGivenUpForAnother() {
        relay.silent = true
        FakeRelay().use { good ->
            val cfg = config(relay.url, good.url)
            start(cfg)
            val waited = waitUntilGivenUp(cfg)
            assertTrue("gave up after $waited ms", waited in 2_500..6_000)

            val wasted = relay.sessions.get()
            repeat(3) { assertTrue(client(cfg).ping()) }
            assertEquals("the silent relay was used again", wasted, relay.sessions.get())

            // What is known about one DC saves the others the wait.
            assertTrue(client(cfg, dc = 4).ping())
            assertTrue(client(cfg, dc = -2).ping())
        }
    }

    /**
     * With nothing better to offer the connection is kept a little longer, but not
     * forever. Plain TCP to Telegram would be better: see testOptions in build.gradle.kts.
     */
    @Test
    fun aSilentRelayIsGivenUpEvenWithoutAnAlternative() {
        relay.silent = true
        val cfg = config()
        start(cfg)
        val waited = waitUntilGivenUp(cfg)
        assertTrue("gave up after $waited ms", waited in 7_000..11_000)

        relay.silent = false
        assertTrue("the relay got no second chance", client(cfg).ping())
    }

    @Test
    fun aSlowAnswerIsNotTakenForSilence() {
        relay.answerDelayMs = 3_600
        val cfg = config()
        start(cfg)
        val tg = client(cfg)
        assertTrue("hung up on a slow route", tg.ping())
        relay.answerDelayMs = 0
        assertTrue(tg.ping())
    }

    @Test
    fun anotherRouteIsUsedWhenTheFirstOneHangsUpAtOnce() {
        relay.rejectWith = 503
        FakeRelay().use { good ->
            val cfg = config(relay.url, good.url)
            start(cfg)
            assertTrue(client(cfg).ping())
            assertEquals(1, good.sessions.get())
        }
    }

    @Test
    fun aTakenPortIsReportedAndNothingIsLeftBehind() {
        val cfg = config()
        ServerSocket(cfg.port, 1, java.net.InetAddress.getByName("127.0.0.1")).use {
            val engine = ProxyEngine(cfg)
            assertTrue(runCatching { engine.start() }.exceptionOrNull() is java.net.BindException)
            assertFalse(engine.isRunning)
            engine.stop()
        }
        start(cfg.copy())
        assertTrue(client(cfg).ping())
    }
}
