package com.flowseal.tgwsproxy.core

import com.flowseal.tgwsproxy.net.HttpLite

/**
 * Port of config.py::refresh_cfproxy_domains + start_cfproxy_domain_refresh.
 *
 * Fetches the CF-proxied domain pool from GitHub every hour. DNS for
 * raw.githubusercontent.com is frequently poisoned in the networks this app
 * targets, so [HttpLite] falls back to DoH and pinned GitHub IPs, like the
 * Python version. Certificate and hostname validation stay enabled against the
 * real hostname, so pinning does not weaken TLS.
 *
 * The last good list is kept through [load] and [save]: when GitHub cannot be
 * reached either, the domains built into the app may be the blocked ones.
 */
class CfDomainRefresher(
    private val load: () -> Saved? = { null },
    private val save: (Saved) -> Unit = {},
) {

    class Saved(val domains: List<String>, val at: Long)

    private companion object {
        const val REFRESH_INTERVAL_MS = 3_600_000L

        /** After a failed fetch, doubling up to the normal interval. */
        const val RETRY_MS = 60_000L

        /** An older list is no better than the one in the app. */
        const val SAVED_TTL_MS = 30 * 86_400_000L
        const val MAX_BODY = 256 * 1024
    }

    @Volatile
    private var thread: Thread? = null

    @Synchronized
    fun start() {
        stop()
        val now = System.currentTimeMillis()
        val saved = runCatching(load).getOrNull()
            ?.takeIf { now - it.at in 0 until SAVED_TTL_MS && it.domains.size >= ProxyConfig.minValidDomains() }
        Balancer.updateDomainsList(saved?.domains ?: ProxyConfig.CFPROXY_DEFAULT_DOMAINS)

        // The proxy may go to sleep and wake up many times an hour.
        val firstAt = if (saved == null) now else saved.at + REFRESH_INTERVAL_MS
        val t = Thread({ loop(firstAt) }, "cf-domains")
        t.isDaemon = true
        thread = t
        t.start()
    }

    @Synchronized
    fun stop() {
        thread?.interrupt()
        thread = null
    }

    private fun loop(firstAt: Long) {
        val me = Thread.currentThread()
        var wait = firstAt - System.currentTimeMillis()
        var retry = RETRY_MS
        try {
            while (true) {
                if (wait > 0) Thread.sleep(minOf(wait, REFRESH_INTERVAL_MS))
                if (thread !== me) return
                val domains = runCatching { fetch() }.getOrNull()
                if (thread !== me) return
                if (domains == null) {
                    wait = retry
                    retry = minOf(retry * 2, REFRESH_INTERVAL_MS)
                } else {
                    Balancer.updateDomainsList(domains)
                    runCatching { save(Saved(domains, System.currentTimeMillis())) }
                    wait = REFRESH_INTERVAL_MS
                    retry = RETRY_MS
                }
            }
        } catch (_: InterruptedException) {
            // stop()
        }
    }

    /** The current list, or null when there is none to be had. */
    private fun fetch(): List<String>? {
        val fetched = download()
        val pool = ProxyConfig.normalizeDomainPool(fetched)
        if (pool.size >= ProxyConfig.minValidDomains()) {
            Logger.i("CF proxy domain pool updated from GitHub (${pool.size} domains)")
            return pool
        }
        if (fetched.isNotEmpty()) {
            Logger.w(
                "Ignoring fetched CF proxy domains due to low-quality payload " +
                    "(total=${fetched.size}, valid=${pool.size}, " +
                    "required>=${ProxyConfig.minValidDomains()}); keeping current domain pool"
            )
        }
        return null
    }

    private fun download(): List<String> {
        val cacheBuster = (1..7).map { 'a' + Crypto.randomInt(26) }.joinToString("")
        val body = try {
            val resp = HttpLite.request(
                HttpLite.Request(
                    url = "${ProxyConfig.CFPROXY_DOMAINS_URL}?$cacheBuster",
                    timeoutMs = 10_000,
                    maxBytes = MAX_BODY,
                )
            )
            if (resp.status != 200) throw java.io.IOException("HTTP ${resp.status}")
            resp.text()
        } catch (e: InterruptedException) {
            throw e
        } catch (e: Exception) {
            Logger.i("CF proxy domain list not refreshed ($e); keeping the current one")
            return emptyList()
        }

        return body.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .map { ProxyConfig.decodeDomain(it) }
            .toList()
    }
}
