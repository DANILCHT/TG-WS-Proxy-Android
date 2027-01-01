package com.flowseal.tgwsproxy.core

import com.flowseal.tgwsproxy.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SettingsValuesTest {

    private val good = Settings.Values(secret = "00112233445566778899aabbccddeeff")

    private fun problem(values: Settings.Values, strict: Boolean = true) = values.problem(strict)?.text

    @Test
    fun theDefaultsAreFine() {
        assertNull(problem(good))
        assertNull(problem(good.copy(dcIp = emptyList())))
        assertNull(problem(good.copy(host = ProxyConfig.ANY_HOST, fakeTlsDomain = "vk.com")))
    }

    @Test
    fun everyMistakeIsNamed() {
        val mistakes = mapOf(
            good.copy(host = "localhost") to R.string.bad_host,
            good.copy(host = "1.2.3") to R.string.bad_host,
            good.copy(port = 0) to R.string.bad_port,
            good.copy(port = -1) to R.string.bad_port,
            good.copy(port = 65536) to R.string.bad_port,
            good.copy(secret = "xyz") to R.string.bad_secret,
            good.copy(secret = "g".repeat(32)) to R.string.bad_secret,
            good.copy(dcIp = listOf("2:149.154.167.220", "4=1.2.3.4")) to R.string.bad_dc_ip,
            good.copy(dcIp = listOf("2:149.154.167.300")) to R.string.bad_dc_ip,
            good.copy(fakeTlsDomain = "vk") to R.string.bad_domain,
            good.copy(frontingSni = "not a domain") to R.string.bad_domain,
            good.copy(tlsSplitDelayMs = 501) to R.string.bad_split_delay,
            good.copy(tlsSplitDelayMs = -1) to R.string.bad_split_delay,
            good.copy(relays = listOf("wss://relay.example.ru", "ftp://x.ru")) to R.string.bad_relay,
            good.copy(relayFirst = true) to R.string.bad_relay_first,
            good.copy(cfUserDomainEnabled = true) to R.string.bad_no_cf_domain,
            good.copy(cfWorkerEnabled = true) to R.string.bad_no_cf_worker,
            good.copy(poolSize = 33) to R.string.bad_pool_size,
            good.copy(bufKb = 3) to R.string.bad_buf,
        )
        for ((values, text) in mistakes) assertEquals(values.toString(), text, problem(values))
    }

    @Test
    fun whatIsSwitchedOffIsNotChecked() {
        assertNull(problem(good.copy(cfUserDomain = listOf("nonsense"))))
        assertEquals(
            R.string.bad_domain, problem(good.copy(cfUserDomainEnabled = true, cfUserDomain = listOf("nonsense"))),
        )
    }

    /** Older versions let such an entry through, and the proxy worked with the others. */
    @Test
    fun anOldUselessEntryDoesNotKeepTheProxyFromStarting() {
        val old = good.copy(cfUserDomainEnabled = true, cfUserDomain = listOf("good.example.com", "nonsense"))
        assertEquals(R.string.bad_domain, problem(old))
        assertNull(problem(old, strict = false))
    }

    @Test
    fun theProxyGetsOnlyWhatIsSwitchedOn() {
        val values = good.copy(
            cfUserDomain = listOf("a.example.com"), cfWorkerDomain = listOf("w.workers.dev"), noSecure = true,
        )
        var config = values.toProxyConfig()
        assertTrue(config.cfproxyUserDomains.isEmpty())
        assertTrue(config.cfproxyWorkerDomains.isEmpty())
        assertTrue(config.disableSecure)
        assertEquals(mapOf(2 to "149.154.167.220", 4 to "149.154.167.220"), config.dcRedirects)
        assertEquals(256 * 1024, config.bufferSize)

        config = values.copy(cfUserDomainEnabled = true, cfWorkerEnabled = true).toProxyConfig()
        assertEquals(listOf("a.example.com"), config.cfproxyUserDomains)
        assertEquals(listOf("w.workers.dev"), config.cfproxyWorkerDomains)
    }

    @Test
    fun listsAreSplitAtWhateverStandsBetween() {
        assertEquals(listOf("a", "b", "c", "d"), Settings.splitList(" a, b;c\r\n\td ,"))
        assertEquals(emptyList<String>(), Settings.splitList(null))
    }

    @Test
    fun aClockSetBackDoesNotStopTheUpdateChecks() {
        val hour = 3_600_000L
        val now = 1_700_000_000_000L
        assertTrue(UpdateManager.hasPassed(now - 7 * hour, 6 * hour, now))
        assertTrue(!UpdateManager.hasPassed(now - 5 * hour, 6 * hour, now))
        assertTrue("the last check lies in the future", UpdateManager.hasPassed(now + 48 * hour, 6 * hour, now))
    }
}
