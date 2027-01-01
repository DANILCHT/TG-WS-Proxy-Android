package com.flowseal.tgwsproxy.ui

import android.Manifest
import android.annotation.SuppressLint
import android.app.StatusBarManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.drawable.Icon
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.view.MenuItem
import android.view.View
import android.widget.CompoundButton
import android.widget.ImageView
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.isVisible
import androidx.core.view.updatePadding
import com.flowseal.tgwsproxy.R
import com.flowseal.tgwsproxy.auto.TelegramWatch
import com.flowseal.tgwsproxy.core.Const
import com.flowseal.tgwsproxy.core.Crypto
import com.flowseal.tgwsproxy.core.Diagnostics
import com.flowseal.tgwsproxy.core.LanAddress
import com.flowseal.tgwsproxy.core.Logger
import com.flowseal.tgwsproxy.core.ProxyConfig
import com.flowseal.tgwsproxy.core.Settings
import com.flowseal.tgwsproxy.core.Stats
import com.flowseal.tgwsproxy.core.UpdateChecker
import com.flowseal.tgwsproxy.core.UpdateManager
import com.flowseal.tgwsproxy.databinding.ActivityMainBinding
import com.flowseal.tgwsproxy.service.ProxyController
import com.flowseal.tgwsproxy.service.ProxyController.Phase
import com.flowseal.tgwsproxy.service.ProxyService
import com.flowseal.tgwsproxy.service.ProxyTileService
import com.flowseal.tgwsproxy.service.ReviveJobService
import com.flowseal.tgwsproxy.service.UpdateJobService
import com.google.android.material.snackbar.Snackbar
import java.util.Locale
import android.provider.Settings as SystemSettings

class MainActivity : AppCompatActivity() {

    private companion object {
        const val RELAY_GUIDE_URL =
            "https://github.com/DANILCHT/TG-WS-Proxy-Android/blob/main/relay/README.md"

        /** How often the counters and the log are refreshed. */
        const val TICK_MS = 1_000L

        const val SAVED_SECTIONS = "open_sections"
    }

    /** One collapsible group of the screen. */
    private class Section(val header: View, val content: View, val chevron: ImageView)

    private lateinit var binding: ActivityMainBinding
    private lateinit var settings: Settings
    private lateinit var proxy: ProxyController
    private lateinit var form: SettingsForm
    private lateinit var dialogs: Dialogs
    private lateinit var updates: UpdateFlow
    private lateinit var sections: List<Section>

    private val handler = Handler(Looper.getMainLooper())
    private val onState: (ProxyController.State) -> Unit = ::showState

    private val ticker = object : Runnable {
        override fun run() {
            showStats()
            showLogs()
            handler.postDelayed(this, TICK_MS)
        }
    }

    private val notificationPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            // The notification of a running proxy was swallowed, so it has to be shown again.
            if (granted) proxy.refresh() else say(getString(R.string.msg_notif_permission))
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
        settings = Settings.get(this)
        proxy = ProxyController.get(this)
        dialogs = Dialogs(this)
        updates = UpdateFlow(this, dialogs, ::say)

        setUpSections(savedInstanceState?.getBooleanArray(SAVED_SECTIONS))
        form = SettingsForm(binding, ::showSaveBar)
        form.show(settings.values)
        setUpSwitches()
        setUpButtons()

        UpdateJobService.schedule(this)
        if (savedInstanceState != null) return
        showFirstRun()
        if (!showUpdate(intent)) updates.checkQuietly()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        showUpdate(intent)
    }

    /** True if the user came here from the notification about an update. */
    private fun showUpdate(intent: Intent?): Boolean {
        if (intent?.getBooleanExtra(UpdateManager.EXTRA_SHOW_UPDATE, false) != true) return false
        updates.checkNow()
        return true
    }

    override fun onStart() {
        super.onStart()
        proxy.screenOpen = true
        // Everything that can change while the app is not on the screen.
        showSwitches()
        proxy.observe(onState)
        handler.post(ticker)
        ReviveJobService.revive(this)
    }

    override fun onResume() {
        super.onResume()
        // The user may come from a dialog of the system that grants something.
        showPermissions()
    }

    override fun onStop() {
        super.onStop()
        proxy.screenOpen = false
        proxy.forget(onState)
        handler.removeCallbacks(ticker)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBooleanArray(SAVED_SECTIONS, sections.map { it.content.isVisible }.toBooleanArray())
    }

    override fun onDestroy() {
        dialogs.closeAll()
        handler.removeCallbacksAndMessages(null)
        super.onDestroy()
    }

    // ------------------------------------------------------------------- wiring

    private fun setUpSections(open: BooleanArray?) = with(binding) {
        sections = listOf(
            Section(evasionHeader, evasionContent, evasionChevron),
            Section(relayHeader, relayContent, relayChevron),
            Section(connectionHeader, connectionContent, connectionChevron),
            Section(maskingHeader, maskingContent, maskingChevron),
            Section(fallbackHeader, fallbackContent, fallbackChevron),
            Section(advancedHeader, advancedContent, advancedChevron),
            Section(appHeader, appContent, appChevron),
            Section(logsHeader, logsContent, logsChevron),
        )
        // Everything starts folded, so that the first screen shows what matters.
        sections.forEachIndexed { i, section ->
            unfold(section, open?.getOrNull(i) == true, animate = false)
            section.header.setOnClickListener { unfold(section, !section.content.isVisible, animate = true) }
        }
    }

    private fun unfold(section: Section, open: Boolean, animate: Boolean) {
        section.content.isVisible = open
        val angle = if (open) 180f else 0f
        if (animate) {
            section.chevron.animate().rotation(angle).setDuration(150).start()
        } else {
            section.chevron.rotation = angle
        }
        ViewCompat.setStateDescription(
            section.header, getString(if (open) R.string.section_open else R.string.section_folded),
        )
    }

    private fun setUpButtons() = with(binding) {
        toolbar.setOnMenuItemClickListener(::onMenuItem)
        toggleButton.setOnClickListener { toggle() }
        openTelegramButton.setOnClickListener { openInTelegram() }
        copyLinkButton.setOnClickListener {
            copy(settings.values.toProxyConfig().linkForOthers())
            say(getString(R.string.msg_copied))
        }
        diagnoseButton.setOnClickListener { runDiagnostics() }

        saveButton.setOnClickListener { saveAndApply() }
        discardButton.setOnClickListener { form.show(settings.values) }
        regenerateSecretButton.setOnClickListener {
            secretInput.setText(Crypto.randomHex(16))
            say(getString(R.string.msg_secret_regenerated))
        }

        usageAccessButton.setOnClickListener { explainUsageAccess() }
        batteryButton.setOnClickListener { allowBackground() }
        backgroundButton.setOnClickListener { allowBackground() }
        addTileButton.isVisible = Build.VERSION.SDK_INT >= 24
        addTileButton.setOnClickListener { addTile() }

        relayGuideButton.setOnClickListener { openUrl(RELAY_GUIDE_URL) }
        notificationSettingsButton.setOnClickListener { openNotificationSettings() }
        checkUpdateButton.setOnClickListener { updates.checkNow() }
        versionText.text = getString(R.string.version_current, UpdateManager.appVersion(this@MainActivity))

        copyLogsButton.setOnClickListener {
            copy(Logger.snapshot().joinToString("\n"))
            say(getString(R.string.msg_copied))
        }
        clearLogsButton.setOnClickListener {
            Logger.clear()
            showLogs()
            say(getString(R.string.msg_logs_cleared))
        }
    }

    private fun onMenuItem(item: MenuItem): Boolean {
        when (item.itemId) {
            R.id.action_restart -> if (!ProxyService.restart(this)) say(getString(R.string.error_background))
            R.id.action_check_update -> updates.checkNow()
            R.id.action_about -> dialogs.show {
                setTitle(R.string.about_title)
                setMessage(R.string.about_body)
                setPositiveButton(R.string.about_close, null)
                setNeutralButton(R.string.action_open_releases) { _, _ -> openUrl(UpdateChecker.RELEASES_PAGE) }
            }

            else -> return false
        }
        return true
    }

    // ------------------------------------------------- switches that work at once

    /** True while the code and not the user moves the switches. */
    private var showing = false

    private fun setUpSwitches() = with(binding) {
        onSwitch(autoOnSwitch, ::setAutoOn)
        onSwitch(autoOffSwitch, ::setAutoOff)
        for (button in listOf(delayNone, delay15s, delay1m, delay5m)) button.isSaveEnabled = false
        autoOffDelayGroup.addOnButtonCheckedListener { _, id, checked ->
            if (checked && !showing) settings.autoOffDelayS = delays().getValue(id)
        }

        onSwitch(autostartSwitch) { settings.autostart = it }
        onSwitch(keepAwakeSwitch) {
            settings.keepAwake = it
            proxy.refresh()
        }
        onSwitch(verboseSwitch) {
            settings.verbose = it
            Logger.verbose = it
        }
        onSwitch(quietNotificationSwitch) {
            settings.quietNotification = it
            proxy.refresh()
        }
        onSwitch(autoUpdateSwitch) {
            settings.autoUpdateCheck = it
            if (it) settings.skippedUpdate = ""
            autoInstallSwitch.isEnabled = it
            UpdateJobService.schedule(this@MainActivity)
        }
        onSwitch(autoInstallSwitch) { settings.autoInstallUpdates = it }
    }

    private fun onSwitch(view: CompoundButton, set: (Boolean) -> Unit) {
        // The settings know better than the saved state of the screen: some of
        // them can be changed from the notification as well.
        view.isSaveEnabled = false
        view.setOnCheckedChangeListener { _, checked -> if (!showing) set(checked) }
    }

    /** The choices for the switch-off delay, in seconds. */
    private fun delays(): Map<Int, Int> = with(binding) {
        linkedMapOf(delayNone.id to 0, delay15s.id to 15, delay1m.id to 60, delay5m.id to 300)
    }

    private fun showSwitches() = with(binding) {
        showing = true
        autoOnSwitch.isChecked = settings.autoOn
        autoOffSwitch.isChecked = settings.autoOff
        val delay = settings.autoOffDelayS
        delays().entries.minByOrNull { Math.abs(it.value - delay) }?.let { autoOffDelayGroup.check(it.key) }
        autostartSwitch.isChecked = settings.autostart
        keepAwakeSwitch.isChecked = settings.keepAwake
        verboseSwitch.isChecked = settings.verbose
        quietNotificationSwitch.isChecked = settings.quietNotification
        autoUpdateSwitch.isChecked = settings.autoUpdateCheck
        autoInstallSwitch.isChecked = settings.autoInstallUpdates
        autoInstallSwitch.isEnabled = settings.autoUpdateCheck
        showing = false
        showPermissions()
    }

    private fun setAutoOn(on: Boolean) {
        settings.autoOn = on
        if (on) {
            if (proxy.state.phase == Phase.STOPPED && !ProxyService.waitForTelegram(this)) {
                say(getString(R.string.error_background))
            }
            askForNotifications()
            if (!TelegramWatch.hasAccess(this)) explainUsageAccess()
        } else if (proxy.state.phase == Phase.STANDBY) {
            proxy.quit()
        }
        showPermissions()
    }

    private fun setAutoOff(on: Boolean) {
        settings.autoOff = on
        proxy.refresh()
        if (on && !TelegramWatch.hasAccess(this)) explainUsageAccess()
        showPermissions()
    }

    // -------------------------------------------------------- what Android allows

    private fun showPermissions() = with(binding) {
        val autoOn = settings.autoOn
        val autoOff = settings.autoOff
        val restricted = !runsInBackground()
        autoOffDelayBox.isVisible = autoOff
        autoOffOnlyHint.isVisible = autoOff && !autoOn
        usageAccessBox.isVisible = (autoOn || autoOff) && !TelegramWatch.hasAccess(this@MainActivity)
        batteryBox.isVisible = autoOn && restricted
        backgroundButton.isVisible = restricted
    }

    private fun explainUsageAccess() {
        val text = buildString {
            append(getString(R.string.usage_access_body))
            // Android 15 guards this access for apps that do not come from a store.
            if (Build.VERSION.SDK_INT >= 35) append("\n\n").append(getString(R.string.usage_access_restricted))
        }
        dialogs.show {
            setTitle(R.string.usage_access_title)
            setMessage(text)
            setPositiveButton(R.string.action_open_settings) { _, _ ->
                if (!TelegramWatch.askForAccess(this@MainActivity)) say(getString(R.string.msg_no_such_screen))
            }
            setNegativeButton(R.string.action_not_now, null)
        }
    }

    private fun runsInBackground(): Boolean = Build.VERSION.SDK_INT < 23 ||
        (getSystemService(Context.POWER_SERVICE) as PowerManager).isIgnoringBatteryOptimizations(packageName)

    @SuppressLint("BatteryLife") // the proxy is of no use when it is asleep
    private fun allowBackground() {
        if (Build.VERSION.SDK_INT < 23) return
        val opened = openFirst(
            Intent(SystemSettings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName")),
            Intent(SystemSettings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS),
        )
        if (!opened) say(getString(R.string.msg_no_such_screen))
    }

    /** Once, and only when there is something to notify about. */
    private fun askForNotifications() {
        if (Build.VERSION.SDK_INT < 33 || settings.notificationsAsked) return
        val permission = Manifest.permission.POST_NOTIFICATIONS
        if (ContextCompat.checkSelfPermission(this, permission) == PackageManager.PERMISSION_GRANTED) return
        settings.notificationsAsked = true
        notificationPermission.launch(permission)
    }

    private fun openNotificationSettings() {
        val details = Intent(
            SystemSettings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName"),
        )
        if (Build.VERSION.SDK_INT >= 26) {
            openFirst(
                Intent(SystemSettings.ACTION_APP_NOTIFICATION_SETTINGS)
                    .putExtra(SystemSettings.EXTRA_APP_PACKAGE, packageName),
                details,
            )
        } else {
            openFirst(details)
        }
    }

    private fun addTile() {
        if (Build.VERSION.SDK_INT < 33) return say(getString(R.string.msg_tile_manual))
        runCatching {
            getSystemService(StatusBarManager::class.java).requestAddTileService(
                ComponentName(this, ProxyTileService::class.java),
                getString(R.string.tile_label),
                Icon.createWithResource(this, R.drawable.ic_stat_proxy),
                mainExecutor,
            ) { result ->
                if (result == StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED) {
                    say(getString(R.string.msg_tile_there))
                }
            }
        }.onFailure { say(getString(R.string.msg_tile_manual)) }
    }

    // ------------------------------------------------------------------- the form

    private fun showSaveBar() = with(binding) {
        val changed = form.changed
        saveBar.isVisible = changed
        // So that the bar does not hide the last section.
        val space = if (changed) resources.getDimensionPixelSize(R.dimen.save_bar_space) else 0
        contentScroll.updatePadding(bottom = space)
    }

    /** False if there is a mistake in the form; the user knows about it then. */
    private fun save(): Boolean {
        if (!form.changed) return true
        val values = form.read()
        values.problem()?.let {
            say(it.describe(this))
            return false
        }
        settings.values = values
        form.show(settings.values)
        return true
    }

    private fun saveAndApply() {
        val before = settings.values.toProxyConfig().linkForThisDevice()
        if (!save()) return
        WindowCompat.getInsetsController(window, binding.root).hide(WindowInsetsCompat.Type.ime())
        when {
            !proxy.alive && !settings.autoOn -> say(getString(R.string.msg_saved))
            !useSettings() -> say(getString(R.string.error_background))
            settings.values.toProxyConfig().linkForThisDevice() == before -> say(getString(R.string.msg_saved_restart))
            else -> say(getString(R.string.msg_saved_link), R.string.action_open_telegram, ::openInTelegram)
        }
    }

    private fun useSettings(): Boolean = if (proxy.alive) {
        ProxyService.restart(this)
    } else {
        // The automatic start is on, so it has only failed to start so far.
        ProxyService.waitForTelegram(this)
    }

    // -------------------------------------------------------------------- the proxy

    private fun toggle() {
        when (proxy.state.phase) {
            Phase.ACTIVE, Phase.STARTING -> proxy.stop()
            Phase.STANDBY, Phase.STOPPED -> {
                if (!save()) return
                if (ProxyService.start(this)) askForNotifications() else say(getString(R.string.error_background))
            }
        }
    }

    private fun showState(state: ProxyController.State) = with(binding) {
        val (title, color, button) = when (state.phase) {
            Phase.ACTIVE -> Triple(R.string.status_running, R.color.status_ok, R.string.action_stop_proxy)
            Phase.STANDBY -> Triple(R.string.status_standby, R.color.status_wait, R.string.action_turn_on_now)
            Phase.STARTING -> Triple(R.string.status_starting, R.color.status_wait, R.string.action_stop_proxy)
            Phase.STOPPED -> Triple(R.string.status_stopped, R.color.status_off, R.string.action_start)
        }
        val tint = ContextCompat.getColor(this@MainActivity, if (state.error != null) R.color.status_error else color)
        statusText.setText(title)
        statusText.setTextColor(tint)
        ViewCompat.setBackgroundTintList(statusDot, ColorStateList.valueOf(tint))
        show(statusDetail, state.error ?: detail(state.phase))
        toggleButton.setText(button)

        val reachable = state.phase == Phase.ACTIVE || state.phase == Phase.STANDBY
        openTelegramButton.isEnabled = reachable
        copyLinkButton.isEnabled = reachable
        statsCard.isVisible = state.phase == Phase.ACTIVE
        showStats()
        // "Do not wait" in the notification turns the switch off.
        if (autoOnSwitch.isChecked != settings.autoOn) showSwitches()
    }

    private fun detail(phase: Phase): String = when (phase) {
        Phase.STOPPED -> getString(R.string.detail_stopped)
        Phase.STARTING -> ""
        Phase.STANDBY -> getString(R.string.detail_standby)
        Phase.ACTIVE -> {
            val values = settings.values
            val lan = if (values.host == ProxyConfig.ANY_HOST) LanAddress.find() else null
            if (lan != null) {
                getString(R.string.detail_active_lan, lan, values.port)
            } else {
                val host = if (values.host == ProxyConfig.ANY_HOST) ProxyConfig.LOOPBACK else values.host
                getString(R.string.detail_active, host, values.port)
            }
        }
    }

    private fun showStats() = with(binding) {
        if (proxy.state.phase != Phase.ACTIVE) return
        show(statUp, Const.humanBytes(Stats.bytesUp.get()))
        show(statDown, Const.humanBytes(Stats.bytesDown.get()))
        show(statActive, Stats.connectionsActive.get().toString())
        val ms = Stats.connectMsAvg
        val route = mainRoute()
        show(statRoute, if (ms > 0) getString(R.string.stat_route_ms, route, ms.toInt()) else route)
    }

    /** Which way to Telegram carried the most connections so far. */
    private fun mainRoute(): String {
        val counts = listOf(
            R.string.route_ws to Stats.connectionsWs.get(),
            R.string.route_relay to Stats.connectionsRelay.get(),
            R.string.route_cf to Stats.connectionsCfproxy.get(),
            R.string.route_tcp to Stats.connectionsTcpFallback.get(),
        )
        val most = counts.maxOf { it.second }
        if (most == 0L) return getString(R.string.placeholder_dash)
        return getString(counts.filter { it.second == most }.singleOrNull()?.first ?: R.string.route_mixed)
    }

    // ------------------------------------------------------------------------ logs

    private var shownLogs = -1L

    private fun showLogs() = with(binding) {
        if (!logsContent.isVisible) return
        if (!statsText.hasSelection()) show(statsText, Stats.summary())
        val version = Logger.version
        // Nobody can copy something out of a text that jumps.
        if (version == shownLogs || logText.hasSelection()) return
        val atTheEnd = !logScroll.canScrollVertically(1)
        shownLogs = version
        logText.text = Logger.snapshot().joinToString("\n")
        if (atTheEnd) logScroll.post { logScroll.scrollTo(0, logText.bottom) }
    }

    // ------------------------------------------------------------------ diagnostics

    private fun runDiagnostics() {
        val progress = dialogs.show {
            setTitle(R.string.diagnostics_title)
            setMessage(R.string.diagnostics_running)
            setCancelable(false)
        } ?: return
        val config = settings.values.toProxyConfig()
        val proxyOn = proxy.state.phase == Phase.ACTIVE
        val russian = Locale.getDefault().language == "ru"
        Thread({
            val text = try {
                Diagnostics.run(config, proxyOn, russian).text()
            } catch (e: Exception) {
                Logger.e("Diagnostics failed", e)
                getString(R.string.diagnostics_failed, e.message ?: e.javaClass.simpleName)
            }
            handler.post {
                progress.dismiss()
                dialogs.show {
                    setTitle(R.string.diagnostics_title)
                    setMessage(text)
                    setPositiveButton(R.string.about_close, null)
                    setNeutralButton(R.string.action_copy_result) { _, _ ->
                        copy(text)
                        say(getString(R.string.msg_copied))
                    }
                }
            }
        }, "diagnostics").apply { isDaemon = true }.start()
    }

    // ------------------------------------------------------------------------ misc

    private fun showFirstRun() {
        if (settings.firstRunDone) return
        val values = settings.values
        dialogs.show {
            setTitle(R.string.first_run_title)
            setMessage(
                getString(R.string.first_run_body, values.host, values.port, values.secret) + "\n\n" +
                    getString(R.string.first_run_telegram) + "\n\n" +
                    getString(R.string.first_run_update_notice)
            )
            setPositiveButton(R.string.first_run_ok) { _, _ -> settings.firstRunDone = true }
            setCancelable(false)
        }
    }

    private fun openInTelegram() {
        val link = settings.values.toProxyConfig().linkForThisDevice()
        if (openUrl(link)) return
        copy(link)
        say(getString(R.string.msg_no_telegram))
    }

    private fun openUrl(url: String): Boolean =
        openFirst(Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))

    /** Opens the first of the screens that exists on this phone. */
    private fun openFirst(vararg intents: Intent): Boolean =
        intents.any { runCatching { startActivity(it) }.isSuccess }

    private fun copy(text: String) {
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        runCatching { clipboard.setPrimaryClip(ClipData.newPlainText("tg-ws-proxy", text)) }
    }

    /** Setting the same text again would drop a selection. */
    private fun show(view: TextView, text: String) {
        if (view.text.toString() != text) view.text = text
    }

    private fun say(text: String) = say(text, 0) {}

    private fun say(text: String, button: Int, action: () -> Unit) {
        if (isDestroyed) return
        val bar = Snackbar.make(binding.root, text, Snackbar.LENGTH_LONG)
        bar.view.findViewById<TextView>(com.google.android.material.R.id.snackbar_text)?.maxLines = 6
        if (button != 0) bar.setAction(button) { action() }.setDuration(8_000)
        if (binding.saveBar.isVisible) bar.anchorView = binding.saveBar
        bar.show()
    }
}
