package de.trpriv.app.core.wifi

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.net.wifi.WifiManager
import androidx.core.content.ContextCompat
import de.trpriv.app.data.Finding
import de.trpriv.app.data.Severity
import java.util.UUID

data class WlanNetwork(
    val ssid: String,
    val bssid: String,
    val frequencyMhz: Int,
    val levelDbm: Int,
    val security: String,
    val cipher: String
) {
    val channel: Int
        get() = when {
            frequencyMhz in 2400..2500 -> (frequencyMhz - 2407) / 5
            frequencyMhz in 5000..6000 -> (frequencyMhz - 5000) / 5
            else -> 0
        }
}

/** WLAN-Umgebungsscan (Standort-Berechtigung erforderlich, Android-Vorgabe). */
class WifiScanner(private val context: Context) {

    fun hasLocationPermission(): Boolean =
        ContextCompat.checkSelfPermission(
            context, Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED

    @Suppress("DEPRECATION")
    fun startScan() {
        wifiManager()?.startScan()
    }

    @SuppressLint("MissingPermission")
    fun currentResults(): List<WlanNetwork> {
        if (!hasLocationPermission()) return emptyList()
        return wifiManager()?.scanResults.orEmpty().map { r ->
            val caps = r.capabilities ?: ""
            val security = when {
                caps.contains("WPA3") -> "WPA3"
                caps.contains("WPA2") -> "WPA2"
                caps.contains("WPA-") || caps.contains("[WPA]") -> "WPA"
                caps.contains("WEP") -> "WEP"
                else -> "Offen"
            }
            val cipher = when {
                caps.contains("TKIP") -> "TKIP"
                caps.contains("CCMP") || caps.contains("AES") -> "CCMP/AES"
                else -> "—"
            }
            WlanNetwork(
                ssid = r.SSID ?: "",
                bssid = r.BSSID ?: "",
                frequencyMhz = r.frequency,
                levelDbm = r.level,
                security = security,
                cipher = cipher
            )
        }.sortedByDescending { it.levelDbm }
    }

    private fun wifiManager(): WifiManager? =
        context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager

    companion object {
        fun analyze(networks: List<WlanNetwork>): List<Finding> {
            val findings = mutableListOf<Finding>()
            networks.forEach { n ->
                val label = n.ssid.ifBlank { n.bssid }
                when {
                    n.security == "WEP" -> findings += finding(
                        label,
                        "WEP-Verschlüsselung aktiv",
                        Severity.CRITICAL,
                        "Netzwerk «$label» (${n.bssid}) nutzt WEP – in Minuten knackbar.",
                        "Security: WEP",
                        "Auf WPA2/WPA3 (CCMP) umstellen."
                    )
                    n.security == "Offen" -> findings += finding(
                        label,
                        "Offenes WLAN",
                        Severity.HIGH,
                        "Netzwerk «$label» (${n.bssid}) ist unverschlüsselt.",
                        "Security: offen",
                        "WPA2/WPA3-PSK mit starkem Schlüssel aktivieren."
                    )
                    n.cipher == "TKIP" -> findings += finding(
                        label,
                        "Veraltetes TKIP",
                        Severity.MEDIUM,
                        "Netzwerk «$label» (${n.bssid}) nutzt das veraltete TKIP.",
                        "Cipher: TKIP",
                        "Nur CCMP/AES erlauben, TKIP deaktivieren."
                    )
                    n.security == "WPA" -> findings += finding(
                        label,
                        "Veraltetes WPA (v1)",
                        Severity.MEDIUM,
                        "Netzwerk «$label» (${n.bssid}) nutzt WPA statt WPA2/WPA3.",
                        "Security: WPA",
                        "Auf WPA2/WPA3 migrieren."
                    )
                }
            }
            return findings
        }

        private fun finding(
            target: String, title: String, sev: Severity,
            desc: String, evidence: String, rec: String
        ) = Finding(
            id = UUID.randomUUID().toString(),
            target = target,
            title = title,
            severity = sev,
            description = desc,
            evidence = evidence,
            recommendation = rec,
            createdAt = System.currentTimeMillis()
        )
    }
}
