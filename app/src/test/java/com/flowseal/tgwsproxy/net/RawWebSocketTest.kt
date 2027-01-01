package com.flowseal.tgwsproxy.net

import com.flowseal.tgwsproxy.core.FakeRelay
import com.flowseal.tgwsproxy.core.eventually
import org.junit.After
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** Life cycle of a WebSocket: nothing may leak and nothing may hang. */
class RawWebSocketTest {

    private val relay = FakeRelay()

    @After
    fun tearDown() = relay.close()

    private fun connect() = RawWebSocket.connect(
        host = "127.0.0.1", domain = "127.0.0.1", port = relay.port, secure = false, timeoutMs = 5_000,
    )

    @Test
    fun socketIsReleasedAfterTheServerClosed() {
        relay.closeUnusedAfterMs = 100
        relay.politeClose = true
        val ws = connect()
        assertNull("expected a CLOSE frame", ws.recv())
        ws.close()
        assertTrue("TCP connection leaked after a server-side close", eventually(3_000) { relay.open == 0 })
    }

    @Test
    fun closeDoesNotWaitForAStuckWriter() {
        relay.stopReading = true
        val ws = connect()
        val writer = thread(isDaemon = true) {
            val chunk = ByteArray(256 * 1024)
            runCatching { while (true) ws.send(chunk) }
        }
        Thread.sleep(700) // let the socket buffers fill up
        assertTrue("the writer was expected to be stuck", writer.isAlive)

        val done = CountDownLatch(1)
        thread(isDaemon = true) { ws.close(); done.countDown() }
        assertTrue("close() hangs behind a stuck write", done.await(3, TimeUnit.SECONDS))
        writer.join(3_000)
        assertTrue("the stuck writer was not released", !writer.isAlive)
    }
}
