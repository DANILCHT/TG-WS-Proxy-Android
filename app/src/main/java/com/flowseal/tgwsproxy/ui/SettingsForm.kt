package com.flowseal.tgwsproxy.ui

import androidx.core.widget.doAfterTextChanged
import com.flowseal.tgwsproxy.core.ProxyConfig
import com.flowseal.tgwsproxy.core.Settings
import com.flowseal.tgwsproxy.databinding.ActivityMainBinding
import java.util.Locale

/**
 * The fields that the proxy itself is configured with. Nothing in here is saved
 * until the user says so; the other switches of the screen work at once.
 */
class SettingsForm(
    private val binding: ActivityMainBinding,
    private val onEdited: () -> Unit,
) {

    /** What the form said before the user touched it. */
    private var original: Settings.Values? = null
    private var filling = false

    init {
        with(binding) {
            for (field in listOf(
                hostInput, portInput, secretInput, dcIpInput, relaysInput, fakeTlsInput, tlsSplitDelayInput,
                frontingSniInput, cfUserDomainInput, cfWorkerDomainInput, poolSizeInput, bufKbInput,
            )) {
                field.doAfterTextChanged { edited() }
            }
            for (switch in listOf(
                relayFirstSwitch, noSecureSwitch, verifyTlsSwitch, tlsSplitSwitch, frontingFirstSwitch,
                bypassVpnSwitch, mobileEvasionSwitch, cfproxySwitch, cfUserSwitch, cfWorkerSwitch,
                forceTestDcSwitch,
            )) {
                switch.setOnCheckedChangeListener { _, _ -> edited() }
            }
        }
    }

    /** True while there is something to save. */
    val changed: Boolean
        get() = original != null && read() != original

    private fun edited() {
        if (filling) return
        enableFields()
        onEdited()
    }

    fun show(v: Settings.Values) {
        filling = true
        with(binding) {
            hostInput.setText(v.host)
            portInput.setText(v.port.toString())
            secretInput.setText(v.secret)
            dcIpInput.setText(v.dcIp.joinToString(", "))
            relaysInput.setText(v.relays.joinToString("\n"))
            relayFirstSwitch.isChecked = v.relayFirst
            noSecureSwitch.isChecked = v.noSecure
            verifyTlsSwitch.isChecked = v.verifyTls
            fakeTlsInput.setText(v.fakeTlsDomain)
            tlsSplitSwitch.isChecked = v.tlsSplit
            tlsSplitDelayInput.setText(v.tlsSplitDelayMs.toString())
            frontingFirstSwitch.isChecked = v.frontingFirst
            frontingSniInput.setText(v.frontingSni)
            bypassVpnSwitch.isChecked = v.bypassVpn
            mobileEvasionSwitch.isChecked = v.mobileEvasion
            cfproxySwitch.isChecked = v.cfproxy
            cfUserSwitch.isChecked = v.cfUserDomainEnabled
            cfUserDomainInput.setText(v.cfUserDomain.joinToString(", "))
            cfWorkerSwitch.isChecked = v.cfWorkerEnabled
            cfWorkerDomainInput.setText(v.cfWorkerDomain.joinToString(", "))
            poolSizeInput.setText(v.poolSize.toString())
            bufKbInput.setText(v.bufKb.toString())
            forceTestDcSwitch.isChecked = v.forceTestDc
        }
        filling = false
        original = read()
        enableFields()
        onEdited()
    }

    private fun enableFields() = with(binding) {
        tlsSplitDelayLayout.isEnabled = tlsSplitSwitch.isChecked
        cfUserDomainLayout.isEnabled = cfUserSwitch.isChecked
        cfWorkerDomainLayout.isEnabled = cfWorkerSwitch.isChecked
    }

    /** What the form says now; check it with [Settings.Values.problem]. */
    fun read(): Settings.Values = with(binding) {
        Settings.Values(
            host = text(hostInput.text).let { if (it.equals("localhost", true)) ProxyConfig.LOOPBACK else it },
            port = number(portInput.text),
            secret = secret(text(secretInput.text)),
            dcIp = Settings.splitList(text(dcIpInput.text)),
            relays = Settings.splitList(text(relaysInput.text)),
            relayFirst = relayFirstSwitch.isChecked,
            noSecure = noSecureSwitch.isChecked,
            verifyTls = verifyTlsSwitch.isChecked,
            fakeTlsDomain = ProxyConfig.cleanDomain(text(fakeTlsInput.text)),
            tlsSplit = tlsSplitSwitch.isChecked,
            tlsSplitDelayMs = if (text(tlsSplitDelayInput.text).isEmpty()) 0 else number(tlsSplitDelayInput.text),
            frontingFirst = frontingFirstSwitch.isChecked,
            frontingSni = ProxyConfig.cleanDomain(text(frontingSniInput.text))
                .ifEmpty { ProxyConfig.DEFAULT_FRONTING_SNI },
            bypassVpn = bypassVpnSwitch.isChecked,
            mobileEvasion = mobileEvasionSwitch.isChecked,
            cfproxy = cfproxySwitch.isChecked,
            cfUserDomainEnabled = cfUserSwitch.isChecked,
            cfUserDomain = Settings.splitList(text(cfUserDomainInput.text)).map { ProxyConfig.cleanDomain(it) },
            cfWorkerEnabled = cfWorkerSwitch.isChecked,
            cfWorkerDomain = Settings.splitList(text(cfWorkerDomainInput.text)),
            poolSize = number(poolSizeInput.text),
            bufKb = number(bufKbInput.text),
            forceTestDc = forceTestDcSwitch.isChecked,
        )
    }

    private fun text(s: CharSequence?): String = s?.toString().orEmpty().trim()

    /** -1 is out of range everywhere, so the check complains about it. */
    private fun number(s: CharSequence?): Int = text(s).toIntOrNull() ?: -1

    /** In links the secret comes with a prefix that tells the kind of the proxy. */
    private fun secret(s: String): String {
        val lower = s.lowercase(Locale.ROOT)
        return if (lower.length == 34 && lower.startsWith("dd")) lower.substring(2) else lower
    }
}
