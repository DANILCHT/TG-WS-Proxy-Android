package com.flowseal.tgwsproxy.core

import android.content.Context
import android.content.SharedPreferences
import androidx.annotation.StringRes
import com.flowseal.tgwsproxy.R
import java.util.Locale

/**
 * Persistent settings, port of utils/default_config.py plus the tray config
 * form fields that make sense on Android.
 */
class Settings private constructor(private val prefs: SharedPreferences) {

    companion object {
        private const val FILE = "tgwsproxy"

        const val KEY_PORT = "port"
        const val KEY_HOST = "host"
        const val KEY_SECRET = "secret"
        const val KEY_DC_IP = "dc_ip"
        const val KEY_VERBOSE = "verbose"
        const val KEY_BUF_KB = "buf_kb"
        const val KEY_POOL_SIZE = "pool_size"
        const val KEY_CFPROXY = "cfproxy"
        const val KEY_CF_USER_ENABLED = "cfproxy_user_domain_enabled"
        const val KEY_CF_USER_DOMAIN = "cfproxy_user_domain"
        const val KEY_CF_WORKER_ENABLED = "cfproxy_worker_enabled"
        const val KEY_CF_WORKER_DOMAIN = "cfproxy_worker_domain"
        const val KEY_FAKE_TLS_DOMAIN = "fake_tls_domain"
        const val KEY_FORCE_TEST_DC = "force_test_dc"
        const val KEY_AUTOSTART = "autostart"
        const val KEY_FIRST_RUN_DONE = "first_run_done"
        const val KEY_TLS_SPLIT = "tls_split"
        const val KEY_TLS_SPLIT_DELAY = "tls_split_delay_ms"
        const val KEY_FRONTING_FIRST = "fronting_first"
        const val KEY_FRONTING_SNI = "fronting_sni"
        const val KEY_BYPASS_VPN = "bypass_vpn"
        const val KEY_MOBILE_EVASION = "mobile_evasion"
        const val KEY_QUIET_NOTIFICATION = "quiet_notification"
        const val KEY_AUTO_UPDATE_CHECK = "auto_update_check"
        const val KEY_UPDATE_SKIPPED = "update_skipped_version"
        const val KEY_UPDATE_LAST_CHECK = "update_last_check"
        const val KEY_AUTO_INSTALL_UPDATES = "auto_install_updates"
        const val KEY_RELAYS = "relays"
        const val KEY_RELAY_FIRST = "relay_first"
        const val KEY_VERIFY_TLS = "verify_tls"
        const val KEY_NO_SECURE = "no_secure"
        const val KEY_WAS_RUNNING = "was_running"
        const val KEY_WAS_ACTIVE = "was_active"
        const val KEY_AUTO_ON = "auto_on_with_telegram"
        const val KEY_AUTO_OFF = "auto_off_with_telegram"
        const val KEY_AUTO_OFF_DELAY = "auto_off_delay_s"
        const val KEY_KEEP_AWAKE = "keep_awake"
        const val KEY_CF_DOMAINS = "cf_domains"
        const val KEY_CF_DOMAINS_AT = "cf_domains_at"
        const val KEY_UPDATE_OFFERED = "update_offered_version"
        const val KEY_UPDATE_OFFERED_AT = "update_offered_at"
        const val KEY_NOTIFICATIONS_ASKED = "notifications_asked"

        const val DEFAULT_PORT = 1443
        const val DEFAULT_HOST = "127.0.0.1"
        val DEFAULT_DC_IP = listOf("2:149.154.167.220", "4:149.154.167.220")
        const val DEFAULT_BUF_KB = 256
        const val DEFAULT_POOL_SIZE = 4
        const val MAX_TLS_SPLIT_DELAY_MS = 500
        const val MAX_POOL_SIZE = 32
        const val MIN_BUF_KB = 4
        const val MAX_BUF_KB = 8 * 1024
        const val DEFAULT_AUTO_OFF_DELAY_S = 15

        /** Entries of a list as people write them. */
        fun splitList(raw: String?): List<String> =
            raw.orEmpty().split(',', ';', ' ', '\t', '\r', '\n').filter { it.isNotEmpty() }

        @Volatile
        private var instance: Settings? = null

        fun get(context: Context): Settings {
            return instance ?: synchronized(this) {
                instance ?: Settings(
                    context.applicationContext
                        .getSharedPreferences(FILE, Context.MODE_PRIVATE)
                ).also { instance = it }
            }
        }
    }

    /**
     * Everything the proxy itself is configured with. Checked and saved as a
     * whole, so that a mistake in one field cannot spoil the stored settings.
     */
    data class Values(
        val host: String = DEFAULT_HOST,
        val port: Int = DEFAULT_PORT,
        val secret: String,
        /**
         * An empty list is allowed, like upstream's bare `--dc-ip`: every DC then
         * goes through the fallbacks (the documented fix for media not loading
         * on non-Premium accounts).
         */
        val dcIp: List<String> = DEFAULT_DC_IP,
        val relays: List<String> = emptyList(),
        val relayFirst: Boolean = false,
        /** Upstream `no_secure`: CF proxy and Workers over ws:// on port 80. */
        val noSecure: Boolean = false,
        val verifyTls: Boolean = true,
        val fakeTlsDomain: String = "",
        val tlsSplit: Boolean = true,
        val tlsSplitDelayMs: Int = 0,
        val frontingFirst: Boolean = false,
        val frontingSni: String = ProxyConfig.DEFAULT_FRONTING_SNI,
        val bypassVpn: Boolean = true,
        val mobileEvasion: Boolean = true,
        val cfproxy: Boolean = true,
        val cfUserDomainEnabled: Boolean = false,
        val cfUserDomain: List<String> = emptyList(),
        val cfWorkerEnabled: Boolean = false,
        val cfWorkerDomain: List<String> = emptyList(),
        val poolSize: Int = DEFAULT_POOL_SIZE,
        val bufKb: Int = DEFAULT_BUF_KB,
        val forceTestDc: Boolean = false,
    ) {

        /**
         * The first thing that is wrong, null if all is well. With [strict] off
         * only what keeps the proxy from starting counts, because settings of
         * an older version may contain entries that are merely useless.
         */
        fun problem(strict: Boolean = true): Problem? {
            if (!ProxyConfig.isIpv4(host)) return Problem(R.string.bad_host)
            if (port !in 1..65535) return Problem(R.string.bad_port)
            if (secret.length != 32 || !secret.all { it in '0'..'9' || it in 'a'..'f' }) {
                return Problem(R.string.bad_secret)
            }
            for (entry in dcIp) {
                if (runCatching { ProxyConfig.parseDcIpList(listOf(entry)) }.isFailure) {
                    return Problem(R.string.bad_dc_ip, entry)
                }
            }
            if (fakeTlsDomain.isNotEmpty() && !ProxyConfig.isValidDomain(fakeTlsDomain)) {
                return Problem(R.string.bad_domain, fakeTlsDomain)
            }
            if (!ProxyConfig.isValidDomain(frontingSni)) return Problem(R.string.bad_domain, frontingSni)
            if (tlsSplitDelayMs !in 0..MAX_TLS_SPLIT_DELAY_MS) {
                return Problem(R.string.bad_split_delay, MAX_TLS_SPLIT_DELAY_MS)
            }
            RelayEndpoint.invalidEntries(relays).firstOrNull()?.let { return Problem(R.string.bad_relay, it) }
            if (relayFirst && relays.isEmpty() && !cfWorkerEnabled) return Problem(R.string.bad_relay_first)
            if (cfUserDomainEnabled) {
                if (cfUserDomain.isEmpty()) return Problem(R.string.bad_no_cf_domain)
                cfUserDomain.firstOrNull { strict && !ProxyConfig.isValidDomain(it) }
                    ?.let { return Problem(R.string.bad_domain, it) }
            }
            if (cfWorkerEnabled && cfWorkerDomain.isEmpty()) return Problem(R.string.bad_no_cf_worker)
            if (poolSize !in 0..MAX_POOL_SIZE) return Problem(R.string.bad_pool_size, MAX_POOL_SIZE)
            if (bufKb !in MIN_BUF_KB..MAX_BUF_KB) return Problem(R.string.bad_buf, MIN_BUF_KB, MAX_BUF_KB)
            return null
        }

        fun toProxyConfig(): ProxyConfig {
            val v = this
            return ProxyConfig().apply {
                port = v.port
                host = v.host
                secret = v.secret
                dcRedirects = runCatching { ProxyConfig.parseDcIpList(v.dcIp) }
                    .getOrElse { ProxyConfig.parseDcIpList(DEFAULT_DC_IP) }
                relays = v.relays
                relayFirst = v.relayFirst
                verifyTls = v.verifyTls
                disableSecure = v.noSecure
                bufferSize = v.bufKb * 1024
                poolSize = v.poolSize
                fallbackCfproxy = v.cfproxy
                cfproxyUserDomains =
                    if (v.cfUserDomainEnabled) ProxyConfig.coerceDomainList(v.cfUserDomain) else emptyList()
                cfproxyWorkerDomains =
                    if (v.cfWorkerEnabled) ProxyConfig.coerceDomainList(v.cfWorkerDomain) else emptyList()
                fakeTlsDomain = v.fakeTlsDomain
                forceTestDc = v.forceTestDc
                fragmentClientHello = v.tlsSplit
                fragmentDelayMs = v.tlsSplitDelayMs.coerceIn(0, MAX_TLS_SPLIT_DELAY_MS)
                frontingFirst = v.frontingFirst
                frontingSni = v.frontingSni
                bypassVpn = v.bypassVpn
                mobileEvasion = v.mobileEvasion
            }
        }
    }

    /** What is wrong with the [Values], in words for the user. */
    class Problem(@StringRes val text: Int, private vararg val args: Any) {
        fun describe(context: Context): String = context.getString(text, *args)
    }

    var values: Values
        get() = Values(
            host = prefs.getString(KEY_HOST, null) ?: DEFAULT_HOST,
            port = prefs.getInt(KEY_PORT, DEFAULT_PORT),
            secret = secret(),
            dcIp = prefs.getString(KEY_DC_IP, null)?.let { splitList(it) } ?: DEFAULT_DC_IP,
            relays = splitList(prefs.getString(KEY_RELAYS, null)),
            relayFirst = prefs.getBoolean(KEY_RELAY_FIRST, false),
            noSecure = prefs.getBoolean(KEY_NO_SECURE, false),
            verifyTls = prefs.getBoolean(KEY_VERIFY_TLS, true),
            fakeTlsDomain = prefs.getString(KEY_FAKE_TLS_DOMAIN, null).orEmpty().trim(),
            tlsSplit = prefs.getBoolean(KEY_TLS_SPLIT, true),
            tlsSplitDelayMs = prefs.getInt(KEY_TLS_SPLIT_DELAY, 0),
            frontingFirst = prefs.getBoolean(KEY_FRONTING_FIRST, false),
            frontingSni = prefs.getString(KEY_FRONTING_SNI, null).orEmpty().trim()
                .ifEmpty { ProxyConfig.DEFAULT_FRONTING_SNI },
            bypassVpn = prefs.getBoolean(KEY_BYPASS_VPN, true),
            mobileEvasion = prefs.getBoolean(KEY_MOBILE_EVASION, true),
            cfproxy = prefs.getBoolean(KEY_CFPROXY, true),
            cfUserDomainEnabled = prefs.getBoolean(KEY_CF_USER_ENABLED, false),
            cfUserDomain = splitList(prefs.getString(KEY_CF_USER_DOMAIN, null)),
            cfWorkerEnabled = prefs.getBoolean(KEY_CF_WORKER_ENABLED, false),
            cfWorkerDomain = splitList(prefs.getString(KEY_CF_WORKER_DOMAIN, null)),
            poolSize = prefs.getInt(KEY_POOL_SIZE, DEFAULT_POOL_SIZE).coerceIn(0, MAX_POOL_SIZE),
            bufKb = prefs.getInt(KEY_BUF_KB, DEFAULT_BUF_KB).coerceIn(MIN_BUF_KB, MAX_BUF_KB),
            forceTestDc = prefs.getBoolean(KEY_FORCE_TEST_DC, false),
        )
        set(v) = prefs.edit()
            .putString(KEY_HOST, v.host)
            .putInt(KEY_PORT, v.port)
            .putString(KEY_SECRET, v.secret)
            .putString(KEY_DC_IP, v.dcIp.joinToString(","))
            .putString(KEY_RELAYS, v.relays.joinToString("\n"))
            .putBoolean(KEY_RELAY_FIRST, v.relayFirst)
            .putBoolean(KEY_NO_SECURE, v.noSecure)
            .putBoolean(KEY_VERIFY_TLS, v.verifyTls)
            .putString(KEY_FAKE_TLS_DOMAIN, v.fakeTlsDomain)
            .putBoolean(KEY_TLS_SPLIT, v.tlsSplit)
            .putInt(KEY_TLS_SPLIT_DELAY, v.tlsSplitDelayMs)
            .putBoolean(KEY_FRONTING_FIRST, v.frontingFirst)
            .putString(KEY_FRONTING_SNI, v.frontingSni)
            .putBoolean(KEY_BYPASS_VPN, v.bypassVpn)
            .putBoolean(KEY_MOBILE_EVASION, v.mobileEvasion)
            .putBoolean(KEY_CFPROXY, v.cfproxy)
            .putBoolean(KEY_CF_USER_ENABLED, v.cfUserDomainEnabled)
            .putString(KEY_CF_USER_DOMAIN, v.cfUserDomain.joinToString(","))
            .putBoolean(KEY_CF_WORKER_ENABLED, v.cfWorkerEnabled)
            .putString(KEY_CF_WORKER_DOMAIN, v.cfWorkerDomain.joinToString(","))
            .putInt(KEY_POOL_SIZE, v.poolSize)
            .putInt(KEY_BUF_KB, v.bufKb)
            .putBoolean(KEY_FORCE_TEST_DC, v.forceTestDc)
            .apply()

    /** Generated on first access, like the desktop tray config does. */
    private fun secret(): String {
        val existing = prefs.getString(KEY_SECRET, null)
        if (existing != null && existing.length == 32) return existing.lowercase(Locale.ROOT)
        return Crypto.randomHex(16).also { prefs.edit().putString(KEY_SECRET, it).apply() }
    }

    var verbose: Boolean
        get() = prefs.getBoolean(KEY_VERBOSE, false)
        set(v) = prefs.edit().putBoolean(KEY_VERBOSE, v).apply()

    var autostart: Boolean
        get() = prefs.getBoolean(KEY_AUTOSTART, false)
        set(v) = prefs.edit().putBoolean(KEY_AUTOSTART, v).apply()

    var firstRunDone: Boolean
        get() = prefs.getBoolean(KEY_FIRST_RUN_DONE, false)
        set(v) = prefs.edit().putBoolean(KEY_FIRST_RUN_DONE, v).apply()

    /**
     * Minimal foreground notification: no counters, no buttons, hidden from the
     * lock screen. A foreground service cannot run with no notification at all.
     */
    var quietNotification: Boolean
        get() = prefs.getBoolean(KEY_QUIET_NOTIFICATION, false)
        set(v) = prefs.edit().putBoolean(KEY_QUIET_NOTIFICATION, v).apply()

    var autoUpdateCheck: Boolean
        get() = prefs.getBoolean(KEY_AUTO_UPDATE_CHECK, true)
        set(v) = prefs.edit().putBoolean(KEY_AUTO_UPDATE_CHECK, v).apply()

    /** Download and install found updates without asking (needs [autoUpdateCheck]). */
    var autoInstallUpdates: Boolean
        get() = prefs.getBoolean(KEY_AUTO_INSTALL_UPDATES, true)
        set(v) = prefs.edit().putBoolean(KEY_AUTO_INSTALL_UPDATES, v).apply()

    /**
     * True while the proxy runs and the user has not stopped it; lets the app
     * come back up after a self-update or after the process was killed.
     */
    var wasRunning: Boolean
        get() = prefs.getBoolean(KEY_WAS_RUNNING, false)
        // commit(): read right before the process may be killed by an update.
        @android.annotation.SuppressLint("ApplySharedPref")
        set(v) {
            prefs.edit().putBoolean(KEY_WAS_RUNNING, v).commit()
        }

    /** With [wasRunning]: whether it was switched on or waited for Telegram. */
    var wasActive: Boolean
        get() = prefs.getBoolean(KEY_WAS_ACTIVE, true)
        set(v) = prefs.edit().putBoolean(KEY_WAS_ACTIVE, v).apply()

    /** Switch the proxy on when Telegram is opened. */
    var autoOn: Boolean
        get() = prefs.getBoolean(KEY_AUTO_ON, false)
        set(v) = prefs.edit().putBoolean(KEY_AUTO_ON, v).apply()

    /** Switch the proxy off when Telegram is left, after [autoOffDelayS]. */
    var autoOff: Boolean
        get() = prefs.getBoolean(KEY_AUTO_OFF, false)
        set(v) = prefs.edit().putBoolean(KEY_AUTO_OFF, v).apply()

    var autoOffDelayS: Int
        get() = prefs.getInt(KEY_AUTO_OFF_DELAY, DEFAULT_AUTO_OFF_DELAY_S).coerceAtLeast(0)
        set(v) = prefs.edit().putInt(KEY_AUTO_OFF_DELAY, v).apply()

    /** Do not let the phone sleep while the proxy is on. */
    var keepAwake: Boolean
        get() = prefs.getBoolean(KEY_KEEP_AWAKE, false)
        set(v) = prefs.edit().putBoolean(KEY_KEEP_AWAKE, v).apply()

    /** The CF proxy domains fetched last. */
    var cfDomains: CfDomainRefresher.Saved?
        get() {
            val at = prefs.getLong(KEY_CF_DOMAINS_AT, 0L)
            val domains = splitList(prefs.getString(KEY_CF_DOMAINS, null))
            return if (at == 0L || domains.isEmpty()) null else CfDomainRefresher.Saved(domains, at)
        }
        set(v) = prefs.edit()
            .putString(KEY_CF_DOMAINS, v?.domains?.joinToString(","))
            .putLong(KEY_CF_DOMAINS_AT, v?.at ?: 0L)
            .apply()

    /** The system asks for the permission only twice, so the app does it once. */
    var notificationsAsked: Boolean
        get() = prefs.getBoolean(KEY_NOTIFICATIONS_ASKED, false)
        set(v) = prefs.edit().putBoolean(KEY_NOTIFICATIONS_ASKED, v).apply()

    /** Version that was offered in the background last, and when. */
    val offeredUpdate: String
        get() = prefs.getString(KEY_UPDATE_OFFERED, "").orEmpty()
    val offeredUpdateAt: Long
        get() = prefs.getLong(KEY_UPDATE_OFFERED_AT, 0L)

    fun updateOffered(version: String, at: Long) = prefs.edit()
        .putString(KEY_UPDATE_OFFERED, version)
        .putLong(KEY_UPDATE_OFFERED_AT, at)
        .apply()

    /** Version the user chose to skip, so it is not offered again. */
    var skippedUpdate: String
        get() = prefs.getString(KEY_UPDATE_SKIPPED, "").orEmpty()
        set(v) = prefs.edit().putString(KEY_UPDATE_SKIPPED, v).apply()

    var lastUpdateCheck: Long
        get() = prefs.getLong(KEY_UPDATE_LAST_CHECK, 0L)
        set(v) = prefs.edit().putLong(KEY_UPDATE_LAST_CHECK, v).apply()
}
