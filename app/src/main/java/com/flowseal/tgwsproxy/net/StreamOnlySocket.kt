package com.flowseal.tgwsproxy.net

import java.io.FileDescriptor
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket
import java.net.SocketAddress
import java.net.SocketImpl
import java.nio.channels.SocketChannel

/**
 * A view of the connected socket [real] without a file descriptor.
 *
 * On Android 8 to 10 the system's `SSLSocketFactory` hands the descriptor of
 * the socket it wraps straight to BoringSSL, which then talks to the kernel by
 * itself and never calls `getOutputStream()`: the ClientHello split done there
 * ([FragmentingSocket]) was silently lost. For a socket without a descriptor
 * the same factory takes its other implementation, the one that reads and
 * writes through the streams. Android 11 and later always use that one.
 */
internal class StreamOnlySocket(private val real: Socket) : Socket(NoDescriptor()) {

    override fun getInputStream(): InputStream = real.getInputStream()
    override fun getOutputStream(): OutputStream = real.getOutputStream()
    override fun getChannel(): SocketChannel? = null

    override fun close() = real.close()
    override fun shutdownInput() = real.shutdownInput()
    override fun shutdownOutput() = real.shutdownOutput()
    override fun isConnected(): Boolean = real.isConnected
    override fun isBound(): Boolean = real.isBound
    override fun isClosed(): Boolean = real.isClosed
    override fun isInputShutdown(): Boolean = real.isInputShutdown
    override fun isOutputShutdown(): Boolean = real.isOutputShutdown

    override fun connect(endpoint: SocketAddress?) = real.connect(endpoint)
    override fun connect(endpoint: SocketAddress?, timeout: Int) = real.connect(endpoint, timeout)
    override fun bind(bindpoint: SocketAddress?) = real.bind(bindpoint)

    override fun getInetAddress(): InetAddress? = real.inetAddress
    override fun getLocalAddress(): InetAddress? = real.localAddress
    override fun getPort(): Int = real.port
    override fun getLocalPort(): Int = real.localPort
    override fun getRemoteSocketAddress(): SocketAddress? = real.remoteSocketAddress
    override fun getLocalSocketAddress(): SocketAddress? = real.localSocketAddress

    override fun setSoTimeout(timeout: Int) { real.soTimeout = timeout }
    override fun getSoTimeout(): Int = real.soTimeout
    override fun setTcpNoDelay(on: Boolean) { real.tcpNoDelay = on }
    override fun getTcpNoDelay(): Boolean = real.tcpNoDelay
    override fun setKeepAlive(on: Boolean) { real.keepAlive = on }
    override fun getKeepAlive(): Boolean = real.keepAlive
    override fun setSoLinger(on: Boolean, linger: Int) = real.setSoLinger(on, linger)
    override fun getSoLinger(): Int = real.soLinger
    override fun setSendBufferSize(size: Int) { real.sendBufferSize = size }
    override fun getSendBufferSize(): Int = real.sendBufferSize
    override fun setReceiveBufferSize(size: Int) { real.receiveBufferSize = size }
    override fun getReceiveBufferSize(): Int = real.receiveBufferSize
    override fun setTrafficClass(tc: Int) { real.trafficClass = tc }
    override fun getTrafficClass(): Int = real.trafficClass
    override fun setReuseAddress(on: Boolean) { real.reuseAddress = on }
    override fun getReuseAddress(): Boolean = real.reuseAddress
    override fun setOOBInline(on: Boolean) { real.oobInline = on }
    override fun getOOBInline(): Boolean = real.oobInline
    override fun sendUrgentData(data: Int) = real.sendUrgentData(data)
    override fun setPerformancePreferences(connectionTime: Int, latency: Int, bandwidth: Int) = Unit

    override fun toString(): String = "StreamOnly($real)"

    /** Satisfies the constructor; [StreamOnlySocket] never lets a call through to it. */
    private class NoDescriptor : SocketImpl() {
        override fun getFileDescriptor(): FileDescriptor = unsupported()
        override fun create(stream: Boolean) = Unit
        override fun connect(host: String?, port: Int): Unit = unsupported()
        override fun connect(address: InetAddress?, port: Int): Unit = unsupported()
        override fun connect(address: SocketAddress?, timeout: Int): Unit = unsupported()
        override fun bind(host: InetAddress?, port: Int): Unit = unsupported()
        override fun listen(backlog: Int): Unit = unsupported()
        override fun accept(s: SocketImpl?): Unit = unsupported()
        override fun getInputStream(): InputStream = unsupported()
        override fun getOutputStream(): OutputStream = unsupported()
        override fun available(): Int = 0
        override fun close() = Unit
        override fun sendUrgentData(data: Int): Unit = unsupported()
        override fun setOption(optID: Int, value: Any?): Unit = unsupported()
        override fun getOption(optID: Int): Any = unsupported()

        private fun unsupported(): Nothing =
            throw UnsupportedOperationException("this socket has no file descriptor")
    }
}
