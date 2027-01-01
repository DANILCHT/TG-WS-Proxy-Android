package com.flowseal.tgwsproxy.net

import android.annotation.SuppressLint
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import com.flowseal.tgwsproxy.core.Logger
import com.flowseal.tgwsproxy.core.NetworkBinder
import com.flowseal.tgwsproxy.core.ProxyConfig
import java.io.IOException
import java.net.Socket
import java.security.KeyStore
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * TLS plumbing for upstream connections.
 *
 * Mirrors upstream 1.10.4 (`create_ssl_context`): certificates are verified
 * against the system trust store; the host name is checked too, except when
 * fronting, where the SNI is deliberately not the server's name and only the
 * chain is validated. Verification can be turned off in the settings for old
 * devices with an outdated trust store — the MTProto payload inside is
 * independently encrypted and authenticated by Telegram either way.
 */
object Tls {

    enum class Verify {
        /** Chain and host name. */
        FULL,

        /** Chain only: used when SNI intentionally differs from the server. */
        CHAIN,

        /** Nothing: explicit per-relay opt-out (self-signed relay certs). */
        NONE,
    }

    @Volatile
    var fragmentByDefault: Boolean = false
        private set

    @Volatile
    var fragmentDelayMs: Long = 0L
        private set

    /** Global switch from the settings; off downgrades every check to NONE. */
    @Volatile
    var verifyCertificates: Boolean = true
        private set

    /**
     * False on Android 7 and older, where the system's TLS writes to the
     * descriptor of the socket directly and there is no way to step in between
     * (see [StreamOnlySocket]). Unit tests run with SDK_INT = 0.
     */
    val canSplitHandshake: Boolean
        get() = (Build.VERSION.SDK_INT >= 26 || Build.VERSION.SDK_INT == 0) && !streamTlsBroken

    /** Set when the stream-based TLS of Android 8-10 misbehaves on this device. */
    @Volatile
    private var streamTlsBroken = false

    fun configure(cfg: ProxyConfig) {
        fragmentByDefault = cfg.fragmentClientHello
        fragmentDelayMs = cfg.fragmentDelayMs.toLong()
        verifyCertificates = cfg.verifyTls
    }

    @SuppressLint("CustomX509TrustManager")
    private val trustAll = object : X509TrustManager {
        @SuppressLint("TrustAllX509TrustManager")
        override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) = Unit

        @SuppressLint("TrustAllX509TrustManager")
        override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) = Unit

        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    }

    private val insecureFactory: SSLSocketFactory by lazy {
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf(trustAll), java.security.SecureRandom())
        ctx.socketFactory
    }

    private val verifyingFactory: SSLSocketFactory by lazy {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(null as KeyStore?)
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, tmf.trustManagers, java.security.SecureRandom())
        ctx.socketFactory
    }

    fun applySocketOpts(socket: Socket, bufferSize: Int) {
        runCatching { socket.tcpNoDelay = true }
        runCatching { socket.keepAlive = true }
        runCatching { socket.receiveBufferSize = bufferSize }
        runCatching { socket.sendBufferSize = bufferSize }
    }

    // Not in OsConstants; the same on every Linux (netinet/tcp.h).
    private const val TCP_KEEPIDLE = 4
    private const val TCP_KEEPINTVL = 5
    private const val TCP_KEEPCNT = 6

    private const val USER_TIMEOUT_MS = 20_000
    private const val KEEPIDLE_S = 60
    private const val KEEPINTVL_S = 10
    private const val KEEPCNT = 3

    /**
     * Makes the kernel give up on a dead connection in seconds: by default it
     * retransmits for about 15 minutes, and the first keepalive goes out after
     * two hours. Only from Android 10 on: before it `fromSocket()` shares the
     * descriptor instead of duplicating it, and closing it kills the socket.
     */
    private fun failFast(socket: Socket) {
        if (Build.VERSION.SDK_INT < 29) return
        runCatching {
            ParcelFileDescriptor.fromSocket(socket).use { pfd ->
                fun set(option: Int, value: Int) = runCatching {
                    Os.setsockoptInt(pfd.fileDescriptor, OsConstants.IPPROTO_TCP, option, value)
                }
                set(OsConstants.TCP_USER_TIMEOUT, USER_TIMEOUT_MS)
                set(TCP_KEEPIDLE, KEEPIDLE_S)
                set(TCP_KEEPINTVL, KEEPINTVL_S)
                set(TCP_KEEPCNT, KEEPCNT)
            }
        }.onFailure { Logger.d("Socket tuning failed: $it") }
    }

    /**
     * Connects a plain TCP socket, routed around an active VPN when the user
     * asked for that. Used by the non-TLS fallbacks as well.
     *
     * With [fragmentHandshake] a TLS ClientHello leaves in two parts, see
     * [FragmentingSocket]. Not inside a VPN tunnel: nothing there can read the
     * packets, and some VPN clients route by the name they sniff from the first
     * one.
     */
    @Throws(Exception::class)
    fun connectPlain(
        host: String,
        port: Int,
        connectTimeoutMs: Int,
        bufferSize: Int,
        fragmentHandshake: Boolean = false,
    ): Socket {
        val split = fragmentHandshake && canSplitHandshake && !NetworkBinder.insideVpn()
        return NetworkBinder.connect(host, port, connectTimeoutMs) {
            val s = if (split) FragmentingSocket(fragmentDelayMs) else UpstreamSocket()
            applySocketOpts(s, bufferSize)
            s
        }.also { failFast(it) }
    }

    /**
     * Connects to [host]:[port] and completes a TLS handshake presenting [sni].
     *
     * When [fragmentHandshake] is set the ClientHello leaves in two TCP
     * segments split inside the SNI, which defeats filters that only inspect
     * the first packet of a connection.
     *
     * [forceVerify] ignores the global switch; used for GitHub and DoH, where a
     * spoofed answer would matter.
     */
    @Throws(Exception::class)
    fun connect(
        host: String,
        port: Int,
        sni: String,
        connectTimeoutMs: Int,
        readTimeoutMs: Int,
        bufferSize: Int,
        fragmentHandshake: Boolean = fragmentByDefault,
        verify: Verify = Verify.FULL,
        hostnameToVerify: String = sni,
        forceVerify: Boolean = false,
    ): SocketStream {
        val mode = if (verifyCertificates || forceVerify) verify else Verify.NONE
        val raw = connectPlain(host, port, connectTimeoutMs, bufferSize, fragmentHandshake)
        val throughStreams = raw is FragmentingSocket && Build.VERSION.SDK_INT in 26..29
        try {
            raw.soTimeout = readTimeoutMs

            val factory = if (mode == Verify.NONE) insecureFactory else verifyingFactory
            val carrier = if (throughStreams) StreamOnlySocket(raw) else raw
            val ssl = factory.createSocket(carrier, sni, port, true) as SSLSocket
            setSni(ssl, sni)
            runCatching { ssl.soTimeout = readTimeoutMs }
            try {
                ssl.startHandshake()
            } catch (e: SSLHandshakeException) {
                if (mode != Verify.NONE && isCertProblem(e)) {
                    Logger.w(
                        "TLS certificate check failed for $sni: ${e.message?.take(120)}. " +
                            "On old devices disable \"Verify TLS certificates\"."
                    )
                }
                throw e
            }
            if (mode == Verify.FULL &&
                !HttpsURLConnection.getDefaultHostnameVerifier().verify(hostnameToVerify, ssl.session)
            ) {
                throw SSLPeerUnverifiedException("certificate does not match $hostnameToVerify")
            }
            return SocketStream(ssl, carrier = raw)
        } catch (e: RuntimeException) {
            runCatching { raw.close() }
            if (throughStreams) {
                streamTlsBroken = true
                Logger.w("TLS split turned off, the system's TLS does not support it here: $e")
            }
            throw IOException("TLS failure: $e", e)
        } catch (e: Throwable) {
            runCatching { raw.close() }
            throw e
        }
    }

    private fun isCertProblem(e: Exception): Boolean {
        var c: Throwable? = e
        while (c != null) {
            if (c is java.security.cert.CertificateException ||
                c is java.security.cert.CertPathValidatorException
            ) return true
            c = c.cause
        }
        return false
    }

    private fun setSni(ssl: SSLSocket, sni: String) {
        if (ProxyConfig.isIpv4(sni)) return // IP literals are not valid SNI
        if (Build.VERSION.SDK_INT >= 24 || Build.VERSION.SDK_INT == 0) {
            runCatching {
                val params = ssl.sslParameters
                params.serverNames = listOf(SNIHostName(sni))
                ssl.sslParameters = params
                return
            }
        }
        // API 21-23: Android's SSLSocketImpl exposes setHostname(String).
        runCatching {
            val m = ssl.javaClass.getMethod("setHostname", String::class.java)
            m.invoke(ssl, sni)
        }.onFailure {
            Logger.d("SNI could not be set for $sni: $it")
        }
    }
}
