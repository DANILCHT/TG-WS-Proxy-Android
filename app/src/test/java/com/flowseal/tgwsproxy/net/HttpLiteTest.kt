package com.flowseal.tgwsproxy.net

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.ConcurrentHashMap

/** The HTTP client behind update checks and downloads, against a local server. */
class HttpLiteTest {

    private val server = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
    private val pages = ConcurrentHashMap<String, String>()
    private val base get() = "http://127.0.0.1:${server.localPort}"

    init {
        Thread({
            while (!server.isClosed) {
                val s = runCatching { server.accept() }.getOrNull() ?: break
                runCatching {
                    val r = s.getInputStream().bufferedReader(Charsets.ISO_8859_1)
                    val path = r.readLine().split(" ")[1]
                    while (r.readLine().isNotEmpty()) { /* headers */ }
                    val page = pages[path] ?: "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
                    s.getOutputStream().write(page.toByteArray(Charsets.ISO_8859_1))
                    s.getOutputStream().flush()
                }
                runCatching { s.close() }
            }
        }, "http").apply { isDaemon = true }.start()
    }

    @After
    fun tearDown() = server.close()

    private fun page(body: String, vararg headers: String) =
        "HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n" +
            headers.joinToString("") { "$it\r\n" } + "\r\n" + body

    /** GitHub signs release downloads; the redirect is about 1 KB long and growing. */
    @Test
    fun followsVeryLongRedirects() {
        val query = "sig=" + "a".repeat(3_000)
        pages["/file"] = "HTTP/1.1 302 Found\r\nLocation: $base/real?$query\r\nContent-Length: 0\r\n\r\n"
        pages["/real?$query"] = page("apk")
        val r = HttpLite.request(HttpLite.Request(url = "$base/file"))
        assertEquals(200, r.status)
        assertEquals("apk", r.text())
    }

    /** A header whose length is a multiple of the old 1 KB limit ended the header block early. */
    @Test
    fun longHeadersDoNotEndTheHeaderBlock() {
        val name = "Content-Security-Policy: "
        pages["/"] = page("body", name + "x".repeat(4096 - name.length), "X-After: 1")
        val r = HttpLite.request(HttpLite.Request(url = "$base/"))
        assertEquals("body", r.text())
        assertEquals("1", r.headers["x-after"])
    }

    @Test
    fun readsChunkedBodies() {
        pages["/c"] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwiki\r\n5;ext=1\r\npedia\r\n0\r\n\r\n"
        assertEquals("wikipedia", HttpLite.request(HttpLite.Request(url = "$base/c")).text())
    }
}
