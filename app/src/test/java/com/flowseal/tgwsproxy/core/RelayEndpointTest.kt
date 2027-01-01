package com.flowseal.tgwsproxy.core

import com.flowseal.tgwsproxy.net.Tls
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RelayEndpointTest {

    @Test
    fun bareDomainIsWorkerStyle() {
        val e = RelayEndpoint.parse("abc.user.workers.dev")!!
        assertTrue(e.secure)
        assertEquals(443, e.port)
        assertEquals("/apiws", e.path)
        assertEquals("abc.user.workers.dev", e.connectAddr)
        assertEquals("/apiws?dst=149.154.167.51&dc=2", e.requestPath("149.154.167.51", 2))
        assertEquals(Tls.Verify.FULL, e.verifyMode())
    }

    @Test
    fun noSecureDefaultsToPort80() {
        val e = RelayEndpoint.parse("abc.workers.dev", defaultSecure = false)!!
        assertFalse(e.secure)
        assertEquals(80, e.port)
    }

    @Test
    fun explicitSchemeWinsOverDefault() {
        assertTrue(RelayEndpoint.parse("wss://a.example.com", defaultSecure = false)!!.secure)
        assertFalse(RelayEndpoint.parse("ws://a.example.com", defaultSecure = true)!!.secure)
    }

    @Test
    fun plainIpWithPortAndPath() {
        val e = RelayEndpoint.parse("ws://203.0.113.7:8080/tg")!!
        assertEquals("203.0.113.7", e.host)
        assertEquals(8080, e.port)
        assertEquals("/tg?dst=1.2.3.4&dc=4", e.requestPath("1.2.3.4", 4))
    }

    @Test
    fun overridesAreParsed() {
        val e = RelayEndpoint.parse(
            "wss://relay.example.ru/apiws?ip=203.0.113.7&sni=vk.com&key=s3cr%2Bt&verify=0"
        )!!
        assertEquals("203.0.113.7", e.connectAddr)
        assertEquals("vk.com", e.sni)
        assertEquals("s3cr+t", e.key)
        assertEquals(Tls.Verify.NONE, e.verifyMode())
        assertEquals("/apiws?dst=1.2.3.4&dc=1&key=s3cr%2Bt", e.requestPath("1.2.3.4", 1))
    }

    @Test
    fun sniOverrideChecksChainOnly() {
        val e = RelayEndpoint.parse("wss://relay.example.ru?sni=vk.com")!!
        assertEquals(Tls.Verify.CHAIN, e.verifyMode())
    }

    @Test
    fun unknownParamsStayInPath() {
        val e = RelayEndpoint.parse("wss://relay.example.ru/x?foo=bar")!!
        assertEquals("/x?foo=bar&dst=1.2.3.4&dc=5", e.requestPath("1.2.3.4", 5))
    }

    @Test
    fun rejectsGarbage() {
        assertNull(RelayEndpoint.parse("ftp://a.example.com"))
        assertNull(RelayEndpoint.parse("not a host"))
        assertNull(RelayEndpoint.parse("a.example.com:99999"))
        assertNull(RelayEndpoint.parse("a.example.com?ip=nope"))
        assertNull(RelayEndpoint.parse("user@a.example.com"))
        assertNull(RelayEndpoint.parse("# comment"))
    }

    @Test
    fun bareWorkerBecomesPlainAndTlsVariants() {
        val list = RelayEndpoint.parseWorkers(listOf("abc.user.workers.dev"), allowTls = true)
        assertEquals(listOf(false, true), list.map { it.secure })
        assertEquals(listOf(80, 443), list.map { it.port })
        assertTrue(list.all { it.cloudflare && it.host == "abc.user.workers.dev" })
        assertEquals(2, list.map { it.id }.toSet().size)
    }

    @Test
    fun noSecureWorkerIsPlainOnly() {
        val list = RelayEndpoint.parseWorkers(listOf("a.workers.dev, b.workers.dev"), allowTls = false)
        assertEquals(2, list.size)
        assertTrue(list.none { it.secure })
    }

    @Test
    fun explicitWorkerSchemeIsKept() {
        val list = RelayEndpoint.parseWorkers(listOf("wss://a.workers.dev", "ws://b.workers.dev:8080"), allowTls = false)
        assertEquals(listOf(true, false), list.map { it.secure })
        assertEquals(8080, list[1].port)
    }

    @Test
    fun configCombinesRelaysAndWorkerVariants() {
        val cfg = ProxyConfig()
        cfg.relays = listOf("wss://relay.example.ru")
        cfg.cfproxyWorkerDomains = listOf("w.example.workers.dev")
        val eps = cfg.relayEndpoints()
        assertEquals(3, eps.size)
        assertFalse(eps[0].cloudflare)
        assertEquals(2, eps.count { it.cloudflare })
        cfg.disableSecure = true
        assertEquals(2, cfg.relayEndpoints().size)
    }

    @Test
    fun listDedupesAndReportsInvalid() {
        val list = RelayEndpoint.parseList(listOf("a.example.com\nwss://a.example.com/apiws", "b.example.com"))
        assertEquals(2, list.size)
        assertEquals(listOf("bad_host"), RelayEndpoint.invalidEntries(listOf("a.example.com bad_host")))
    }

    /** A password is taken as it is written; only real escapes are resolved. */
    @Test
    fun theKeyMayContainPlusAndPercent() {
        fun key(raw: String) = RelayEndpoint.parse("wss://relay.example.ru?key=$raw")?.key
        assertEquals("a+b", key("a+b"))
        assertEquals("100%", key("100%"))
        assertEquals("a%zz", key("a%zz"))
        assertEquals("a b&c", key("a%20b%26c"))

        val path = RelayEndpoint.parse("wss://relay.example.ru?key=a+b%")!!.requestPath("149.154.167.51", 2)
        assertTrue(path, path.endsWith("&key=a%2Bb%25"))
    }

    @Test
    fun aHostInCapitalsIsTheSameHost() {
        val a = RelayEndpoint.parse("WSS://Relay.Example.RU/apiws")!!
        assertEquals(RelayEndpoint.parse("wss://relay.example.ru/apiws"), a)
        assertEquals("relay.example.ru", a.host)
    }

    @Test
    fun selfHostedRelayNeverSplitsClientHello() {
        // Whitelist filters must read the allowed SNI in the first packet.
        val relay = RelayEndpoint.parse("wss://relay.example.ru?ip=203.0.113.7&sni=vk.com")!!
        assertFalse(relay.splitClientHello(globalSplit = true))
        assertFalse(relay.splitClientHello(globalSplit = false))
    }

    @Test
    fun workerFollowsGlobalSplitSetting() {
        val worker = RelayEndpoint.parseWorkers(listOf("abc.user.workers.dev"), allowTls = true)
            .first { it.secure }
        assertTrue(worker.splitClientHello(globalSplit = true))
        assertFalse(worker.splitClientHello(globalSplit = false))
    }

    /** How much of the ClientHello arrives at first when [endpoint] connects, and how long all of it is. */
    private fun firstPacket(endpoint: (port: Int) -> RelayEndpoint?): Pair<Int, Int> =
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val seen = FutureTask {
                server.accept().use { s ->
                    s.soTimeout = 5_000
                    val buf = ByteArray(16 * 1024)
                    val first = s.getInputStream().read(buf)
                    first to 5 + ((buf[3].toInt() and 0xff) shl 8) + (buf[4].toInt() and 0xff)
                }
            }
            Thread(seen).start()
            // The server hangs up in the middle of the handshake.
            assertTrue(runCatching { endpoint(server.localPort)!!.connect("149.154.167.51", 2, 3_000, 32 * 1024) }.isFailure)
            seen.get(6, TimeUnit.SECONDS)
        }

    @Test
    fun onTheWireOnlyWorkersGetASplitClientHello() {
        Tls.configure(ProxyConfig().apply { fragmentClientHello = true; fragmentDelayMs = 200 })
        try {
            val relay = firstPacket { RelayEndpoint.parse("wss://relay.example.ru:$it?ip=127.0.0.1&sni=vk.com&verify=0") }
            assertEquals(relay.second, relay.first)
            val worker = firstPacket {
                RelayEndpoint.parse("wss://abc.user.workers.dev:$it?ip=127.0.0.1&verify=0", cloudflare = true)
            }
            assertTrue("$worker", worker.first < worker.second)
        } finally {
            Tls.configure(ProxyConfig().apply { fragmentClientHello = false })
        }
    }
}
