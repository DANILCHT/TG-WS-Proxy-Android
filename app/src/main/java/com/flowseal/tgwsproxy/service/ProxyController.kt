package com.flowseal.tgwsproxy.service

import android.annotation.SuppressLint
import android.content.Context
import android.media.AudioManager
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import com.flowseal.tgwsproxy.R
import com.flowseal.tgwsproxy.auto.AutoOff
import com.flowseal.tgwsproxy.auto.Gate
import com.flowseal.tgwsproxy.auto.TelegramWatch
import com.flowseal.tgwsproxy.core.CfDomainRefresher
import com.flowseal.tgwsproxy.core.Logger
import com.flowseal.tgwsproxy.core.ProxyEngine
import com.flowseal.tgwsproxy.core.Settings
import com.flowseal.tgwsproxy.core.Stats
import java.net.BindException
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.atomic.AtomicInteger

/**
 * Starts and stops the engine, by request and together with Telegram.
 *
 * There is one controller per process and it does everything on one thread, so
 * two engines can never get in each other's way. [ProxyService] only keeps the
 * process alive meanwhile; use it to start the proxy.
 */
class ProxyController private constructor(private val app: Context) {

    companion object {
        /** Another copy of the proxy may need a moment to give the port back. */
        private const val START_TRIES = 10
        private const val START_RETRY_MS = 500L

        /** How often to look whether Telegram is still open. */
        private const val LOOK_MS = 2_000L
        private const val LOOK_SCREEN_OFF_MS = 5_000L

        @SuppressLint("StaticFieldLeak") // it is the application context
        @Volatile
        private var instance: ProxyController? = null

        fun get(context: Context): ProxyController = instance ?: synchronized(this) {
            instance ?: ProxyController(context.applicationContext).also { instance = it }
        }
    }

    enum class Phase {
        STOPPED,
        STARTING,

        /** Waits for Telegram: only the port is open. */
        STANDBY,
        ACTIVE,
    }

    /** [error] is a text for the user; the proxy can have a problem and still be running. */
    class State(val phase: Phase, val error: String? = null)

    private val settings = Settings.get(app)
    private val worker = Handler(HandlerThread("proxy").apply { start() }.looper)
    private val main = Handler(Looper.getMainLooper())
    private val listeners = CopyOnWriteArraySet<(State) -> Unit>()

    private val telegram = TelegramWatch(app)
    private val awake = Awake(app, worker)
    private val gate = Gate()
    private val power = app.getSystemService(Context.POWER_SERVICE) as PowerManager
    private val audio = app.getSystemService(Context.AUDIO_SERVICE) as? AudioManager

    @Volatile
    var state = State(Phase.STOPPED)
        private set

    @Volatile
    var engine: ProxyEngine? = null
        private set

    /** The settings that [engine] runs with. */
    private var startedWith: Settings.Values? = null

    /** The app is on the screen and shows by itself what there is to say. */
    @Volatile
    var screenOpen = false

    private val requests = AtomicInteger()

    /** The next attempt to start, while the port is taken. */
    @Volatile
    private var retry: Runnable? = null

    /** The proxy runs or waits, or somebody has just asked for that. */
    val alive: Boolean
        get() = engine != null || retry != null || requests.get() > 0

    // ---------------------------------------------------------------- listeners

    /** [listener] is called on the main thread, right away and after every change. */
    fun observe(listener: (State) -> Unit) {
        listeners.add(listener)
        listener(state)
    }

    fun forget(listener: (State) -> Unit) {
        listeners.remove(listener)
    }

    private val tell = Runnable {
        val now = state
        for (l in listeners) l(now)
    }

    private fun publish(next: State) {
        state = next
        main.removeCallbacks(tell)
        main.post(tell)
    }

    // ----------------------------------------------------------------- requests

    /** Switches the proxy on, with the settings as they are now. */
    fun start() = request { launch(active = true) }

    /** Opens the port and waits for Telegram, unless the proxy is on already. */
    fun waitForTelegram() = request { launch(active = false) }

    /**
     * As it was before the process died. Whether Telegram has been left in the
     * meantime is not known, but when the proxy goes on and off with it, it is
     * enough to wait: an open Telegram connects at once.
     */
    fun restore() = request {
        launch(active = !settings.autoOn || (settings.wasActive && !settings.autoOff))
    }

    /** Starts afresh, with the settings as they are now. */
    fun restart() = request {
        val active = engine?.mode != ProxyEngine.Mode.STANDBY
        stopEngine()
        launch(active)
    }

    /** By hand. With the automatic start on the proxy goes on waiting for Telegram. */
    fun stop() {
        worker.post {
            if (engine == null && retry == null) return@post
            gate.switchedOff(System.currentTimeMillis(), SystemClock.elapsedRealtime())
            switchOff()
        }
    }

    /** Stops the proxy and the waiting. */
    fun quit() {
        worker.post { shutDown() }
    }

    /** The service is gone, and without it the process will not live long. Not what the user wanted. */
    fun abandon() {
        worker.post {
            cancelRetry()
            stopEngine()
            publish(State(Phase.STOPPED))
        }
    }

    /** The settings that need no restart have changed. */
    fun refresh() {
        worker.post {
            if (engine != null) modeChanged()
        }
    }

    private fun request(work: () -> Unit) {
        requests.incrementAndGet()
        worker.post {
            try {
                work()
            } finally {
                requests.decrementAndGet()
                publish(state) // whoever looks at [alive] can decide now
            }
        }
    }

    // ------------------------------------------- everything below is the worker

    private fun launch(active: Boolean, triesLeft: Int = START_TRIES) {
        cancelRetry()
        val values = settings.values
        engine?.let {
            if (values == startedWith) {
                if (active) it.resume()
                return
            }
            stopEngine()
        }
        values.problem(strict = false)?.let { return fail(it.describe(app)) }
        if (state.phase != Phase.STARTING) publish(State(Phase.STARTING))

        lastMode = null
        openedByClient = false
        val fresh = ProxyEngine(values.toProxyConfig(), EngineOwner())
        try {
            fresh.start(active)
        } catch (e: Exception) {
            if (e is BindException && triesLeft > 0) {
                val next = Runnable { launch(active, triesLeft - 1) }
                retry = next
                worker.postDelayed(next, START_RETRY_MS)
            } else {
                Logger.e("Cannot start the proxy", e)
                fail(describe(e, values))
            }
            return
        }
        engine = fresh
        startedWith = values
        settings.wasRunning = true
        ReviveJobService.schedule(app)
        modeChanged()
    }

    private fun cancelRetry() {
        retry?.let { worker.removeCallbacks(it) }
        retry = null
    }

    private fun describe(e: Exception, values: Settings.Values): String {
        val m = e.message.orEmpty()
        return when {
            "EADDRINUSE" in m || "in use" in m -> app.getString(R.string.error_port_busy, values.port)
            "EACCES" in m || "Permission denied" in m -> app.getString(R.string.error_port_forbidden, values.port)
            "EADDRNOTAVAIL" in m || "Cannot assign" in m -> app.getString(R.string.error_host_foreign, values.host)
            else -> app.getString(R.string.error_start, m.ifEmpty { e.javaClass.simpleName })
        }
    }

    private fun fail(error: String) {
        cancelRetry()
        ReviveJobService.cancel(app)
        stopEngine()
        publish(State(Phase.STOPPED, error))
    }

    private fun switchOff() {
        val e = engine
        when {
            !settings.autoOn -> shutDown()
            e != null -> e.suspend()
            else -> launch(active = false)
        }
    }

    private fun shutDown() {
        cancelRetry()
        settings.wasRunning = false
        ReviveJobService.cancel(app)
        stopEngine()
        publish(State(Phase.STOPPED))
    }

    private fun stopEngine() {
        worker.removeCallbacks(look)
        engine?.stop()
        engine = null
        awake.proxyOff()
    }

    private var lastMode: ProxyEngine.Mode? = null

    /** The engine went to another mode, or something that depends on the mode has changed. */
    private fun modeChanged() {
        val e = engine ?: return
        val mode = e.mode
        val active = mode == ProxyEngine.Mode.ACTIVE
        worker.removeCallbacks(look)
        if (active) {
            awake.proxyOn(settings.keepAwake)
            if (lastMode != mode) {
                gate.switchedOn()
                autoOff = AutoOff(opened = openedByClient, since = System.currentTimeMillis())
                openedByClient = false
            }
            if (settings.autoOff) worker.postDelayed(look, LOOK_MS)
        } else {
            awake.proxyOff()
        }
        if (lastMode != mode) settings.wasActive = active
        lastMode = mode

        val error = if (e.lastError == null) null else app.getString(R.string.error_port_busy, e.config.port)
        publish(State(if (active) Phase.ACTIVE else Phase.STANDBY, error))
    }

    // ------------------------------------------------------ together with Telegram

    private var autoOff = AutoOff(opened = false, since = 0L)

    /** Set when a connection wakes the proxy, as opposed to a tap on a button. */
    @Volatile
    private var openedByClient = false

    /** When data moved the last time, time since boot. */
    @Volatile
    private var localAt = 0L

    @Volatile
    private var remoteAt = 0L

    private val look = object : Runnable {
        override fun run() {
            val e = engine ?: return
            if (e.mode != ProxyEngine.Mode.ACTIVE || !settings.autoOff) return
            val now = AutoOff.Look(
                now = SystemClock.elapsedRealtime(),
                screen = telegram.look(),
                connections = e.sessionCount,
                bytes = Stats.bytesUp.get() + Stats.bytesDown.get(),
                localAt = localAt,
                remoteAt = remoteAt,
                calling = audio?.mode == AudioManager.MODE_IN_COMMUNICATION,
            )
            if (autoOff.isTime(now, settings.autoOffDelayS * 1000L)) {
                Logger.i("Telegram was left, switching off")
                switchOff()
            } else {
                worker.postDelayed(this, if (power.isInteractive) LOOK_MS else LOOK_SCREEN_OFF_MS)
            }
        }
    }

    /** Called on the threads of the engine. */
    private inner class EngineOwner : ProxyEngine.Owner {

        override fun admit(fromThisDevice: Boolean, arrival: Boolean): Boolean {
            val ok = gate.admit(
                remote = !fromThisDevice,
                arrival = arrival,
                screen = if (fromThisDevice) telegram.look() else null,
                wall = System.currentTimeMillis(),
                now = SystemClock.elapsedRealtime(),
            )
            if (ok) openedByClient = true
            return ok
        }

        override fun onModeChanged() {
            worker.post(::modeChanged)
        }

        override fun onActivity(fromThisDevice: Boolean) {
            val now = SystemClock.elapsedRealtime()
            if (fromThisDevice) localAt = now else remoteAt = now
            awake.dataMoved()
        }

        override fun savedDomains(): CfDomainRefresher.Saved? = settings.cfDomains

        override fun saveDomains(saved: CfDomainRefresher.Saved) {
            settings.cfDomains = saved
        }
    }
}
