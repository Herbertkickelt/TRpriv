package de.trpriv.app.core.bt

import android.Manifest
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat
import de.trpriv.app.data.Finding
import de.trpriv.app.data.Severity
import java.io.IOException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.resume

private const val CLASSIC_TIMEOUT_MS = 3_000L
private const val BLE_TIMEOUT_MS = 4_000L

/**
 * 'Auto-Overtake' als reine **Autorisierungs-Prüfung**: Es wird nur getestet,
 * ob ein Bluetooth-Dienst eine Verbindung OHNE vorheriges Pairing annimmt
 * ('offene Tür testen und schließen'). Danach wird sofort getrennt:
 * KEINE Lese-/Schreib-Operationen auf Characteristics, keine initiierten
 * Pairing-Versuche, KEINE AT-Kommandos, KEINE Datenübertragung – nur Detektion + Evidence.
 * Löst der Stack dennoch einen Pairing-Dialog aus, ist das selbst Evidence für
 * erforderliche Authentifizierung (Dialog ablehnen) – der Verbund zählt nicht als Finding.
 * Ausschließlich für autorisierte Engagements mit eigenen/zugewiesenen Geräten.
 */
class BtServiceProbe(private val context: Context) {

    /** Ergebnis einer einzelnen Dienst-Prüfung. */
    data class ProbeResult(
        val serviceName: String,
        val uuid: String,
        val connected: Boolean,
        val authRequired: Boolean,
        val error: String,
        val ms: Long,
        /** Nur BLE: Anzahl erkannter GATT-Dienste (Evidence). */
        val servicesCount: Int = 0
    )

    /**
     * Prüft [device]: Classic-Geräte per RFCOMM-Connect auf [COMMON_UUIDS],
     * BLE-Geräte per GATT-Connect mit Service-Discovery. Läuft auf Dispatchers.IO,
     * Log-Zeilen werden live (geordnet) an [onLog] geliefert.
     */
    suspend fun probe(
        device: BluetoothScanSession.BtFound,
        onLog: suspend (String) -> Unit
    ): List<ProbeResult> = coroutineScope {
        // Log-Kanal: Callbacks kommen von Binder-Threads, onLog vom UI-Kontext –
        // der Drainer garantiert FIFO-Lieferung, bis die Probe endet.
        val logChannel = Channel<String>(Channel.UNLIMITED)
        val drainer = launch {
            for (line in logChannel) onLog(line)
        }
        val results = withContext(Dispatchers.IO) {
            try {
                runProbe(device) { logChannel.trySend(it) }
            } finally {
                logChannel.close()
            }
        }
        drainer.join()
        results
    }

    private suspend fun runProbe(
        device: BluetoothScanSession.BtFound,
        log: (String) -> Unit
    ): List<ProbeResult> {
        if (!hasConnectPermission()) {
            log("Berechtigung BLUETOOTH_CONNECT fehlt – Overtake-Test nicht möglich.")
            return emptyList()
        }
        val adapter = (context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter
        if (adapter == null) {
            log("Kein Bluetooth-Adapter vorhanden – Overtake-Test nicht möglich.")
            return emptyList()
        }
        if (!adapter.isEnabled) {
            log("Bluetooth ist ausgeschaltet – Overtake-Test nicht möglich.")
            return emptyList()
        }
        val remote = runCatching { adapter.getRemoteDevice(device.address) }.getOrNull()
        if (remote == null) {
            log("Gerät ${device.address} lässt sich nicht auflösen.")
            return emptyList()
        }
        // laufende Discovery stört RFCOMM-Connects → vorher abbrechen
        runCatching { adapter.cancelDiscovery() }
        log("Auto-Overtake-Prüfung: ${device.name.ifBlank { device.address }} (${device.address})" +
            " – nur Autorisierungstest, keine Datenübertragung.")
        return if (device.ble) {
            listOf(probeBle(remote, log))
        } else {
            COMMON_UUIDS.map { probeClassic(remote, it, log) }
        }
    }

    private fun hasConnectPermission(): Boolean {
        val p = if (Build.VERSION.SDK_INT >= 31) Manifest.permission.BLUETOOTH_CONNECT
        else Manifest.permission.BLUETOOTH
        return ContextCompat.checkSelfPermission(context, p) == PackageManager.PERMISSION_GRANTED
    }

    /**
     * Classic: unsicherer RFCOMM-Socket zum Dienst, connect() mit Timeout.
     * connect()==true ohne vorheriges Pairing → authRequired=false = exponiert;
     * IOException/SecurityException/Timeout → abgelehnt bzw. Fehler (kein Finding).
     */
    private suspend fun probeClassic(
        device: BluetoothDevice,
        service: Pair<String, String>,
        log: (String) -> Unit
    ): ProbeResult {
        val (serviceName, uuid) = service
        val start = System.currentTimeMillis()
        val bonded = runCatching { device.bondState == BluetoothDevice.BOND_BONDED }.getOrDefault(false)
        log("Classic · $serviceName: Verbindungstest${if (bonded) " (Gerät bereits gepairt)" else ""} …")
        val socket = try {
            device.createInsecureRfcommSocketToServiceRecord(UUID.fromString(uuid))
        } catch (e: Exception) {
            return ProbeResult(
                serviceName, uuid, connected = false, authRequired = true,
                error = "Socket nicht erstellbar: ${e.message ?: e.javaClass.simpleName}",
                ms = System.currentTimeMillis() - start
            )
        }
        val err = AtomicReference("")
        // withTimeoutOrNull bricht bei Timeout ab; socket.close() im finally
        // unblockt einen hängenden connect() (offene Tür wird wieder geschlossen).
        val ok: Boolean? = try {
            withTimeoutOrNull(CLASSIC_TIMEOUT_MS) {
                try {
                    runInterruptible { socket.connect() }
                    true
                } catch (e: IOException) {
                    err.set(e.message ?: e.javaClass.simpleName)
                    false
                } catch (e: SecurityException) {
                    err.set("Berechtigung: ${e.message ?: "SecurityException"}")
                    false
                }
            }
        } finally {
            runCatching { socket.close() }
        }
        val connected = ok == true
        val error = when (ok) {
            null -> "Timeout nach ${CLASSIC_TIMEOUT_MS / 1000}s"
            true -> ""
            false -> err.get()
        }
        val ms = System.currentTimeMillis() - start
        // bondState kann erst DURCH den Connect aktualisiert werden (löst der Stack ein
        // Just-Works-Pairing aus, steht er danach auf BOND_BONDING/BOND_BONDED): nach
        // erfolgreichem Connect neu lesen, sonst drohen falsche 'ohne Pairing'-Findings.
        val bondedAfter = if (connected)
            runCatching { device.bondState != BluetoothDevice.BOND_NONE }.getOrDefault(bonded)
        else bonded
        val authRequired = !(connected && !bondedAfter)
        log(
            when {
                connected && !bondedAfter ->
                    "Classic · $serviceName: VERBUNDEN ohne Pairing – Dienst ohne Authentifizierung erreichbar ($ms ms)."
                connected ->
                    "Classic · $serviceName: verbunden – Pairing vorhanden (vorher gepairt oder vom Connect ausgelöst), " +
                        "keine Aussage über Autorisierung ($ms ms)."
                else -> "Classic · $serviceName: abgelehnt/fehlerhaft ($error) – $ms ms."
            }
        )
        return ProbeResult(serviceName, uuid, connected, authRequired, error, ms)
    }

    /**
     * BLE: connectGatt(autoConnect=false), bei CONNECTED discoverServices()
     * (nur Service-Erkennung als Evidence), danach disconnect/close.
     * Gesamter Ablauf mit Timeout – KEINE Characteristic-Zugriffe.
     */
    private suspend fun probeBle(device: BluetoothDevice, log: (String) -> Unit): ProbeResult {
        val start = System.currentTimeMillis()
        val bonded = runCatching { device.bondState == BluetoothDevice.BOND_BONDED }.getOrDefault(false)
        log("BLE · GATT: verbinde (autoConnect=false)${if (bonded) " – Gerät bereits gepairt" else ""} …")
        val connected = AtomicBoolean(false)
        val servicesCount = AtomicInteger(0)
        val discovered = AtomicBoolean(false)
        var syncError = ""
        val gatt: BluetoothGatt? = try {
            withTimeoutOrNull(BLE_TIMEOUT_MS) {
                suspendCancellableCoroutine { cont ->
                    val cb = object : BluetoothGattCallback() {
                        override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
                            when (newState) {
                                BluetoothProfile.STATE_CONNECTED -> {
                                    connected.set(true)
                                    log("BLE · GATT: verbunden – discoverServices() …")
                                    runCatching { g.discoverServices() }
                                }
                                BluetoothProfile.STATE_DISCONNECTED -> {
                                    if (!discovered.get() && cont.isActive) {
                                        log("BLE · GATT: getrennt (status=$status), bevor Dienste erkannt wurden.")
                                        cont.resume(null)
                                    } else if (discovered.get()) {
                                        log("BLE · GATT: Verbindung getrennt (status=$status).")
                                    }
                                }
                            }
                        }

                        override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
                            discovered.set(true)
                            servicesCount.set(g.services.size)
                            log("BLE · GATT: ${servicesCount.get()} Dienste erkannt (status=$status).")
                            if (cont.isActive) cont.resume(g)
                        }
                    }
                    val g = runCatching { device.connectGatt(context, false, cb) }.getOrNull()
                    if (g == null) {
                        if (cont.isActive) cont.resume(null)
                        return@suspendCancellableCoroutine
                    }
                    cont.invokeOnCancellation {
                        runCatching { g.disconnect() }
                        runCatching { g.close() }
                    }
                }
            }
        } catch (e: SecurityException) {
            syncError = "Berechtigung: ${e.message ?: "SecurityException"}"
            null
        }
        // sauber trennen (offene Tür schließen) – auch nach regulärem Ende
        if (gatt != null) {
            runCatching { gatt.disconnect() }
            runCatching { gatt.close() }
        }
        val isConnected = connected.get()
        val count = servicesCount.get()
        val error = if (syncError.isNotBlank()) syncError else when {
            gatt == null && !isConnected -> "Verbindung abgelehnt oder ${BLE_TIMEOUT_MS / 1000}s-Timeout"
            gatt == null -> "verbunden, aber Dienste nicht erkannt (${BLE_TIMEOUT_MS / 1000}s-Timeout)"
            isConnected && count == 0 -> "verbunden, keine Dienste erkannt"
            else -> ""
        }
        val ms = System.currentTimeMillis() - start
        // bondState wie in probeClassic: nach dem Connect neu lesen, ein durch den
        // Connect ausgelöstes (Just-Works-)Pairing darf kein 'ohne Pairing'-Finding ergeben.
        val bondedAfter = if (isConnected)
            runCatching { device.bondState != BluetoothDevice.BOND_NONE }.getOrDefault(bonded)
        else bonded
        val authRequired = !(isConnected && !bondedAfter)
        log(
            when {
                isConnected && !bondedAfter ->
                    "BLE · GATT: VERBUNDEN ohne Pairing – $count Dienste erreichbar ($ms ms)."
                isConnected ->
                    "BLE · GATT: verbunden – Pairing vorhanden (vorher gepairt oder vom Connect ausgelöst), " +
                        "keine Aussage über Autorisierung ($ms ms)."
                else -> "BLE · GATT: nicht verbunden ($error) – $ms ms."
            }
        )
        return ProbeResult("BLE GATT", "", isConnected, authRequired, error, ms, count)
    }

    companion object {

        /** Häufige Classic-Dienste (SDP-UUID + Anzeigename) für den Verbindungstest. */
        val COMMON_UUIDS: List<Pair<String, String>> = listOf(
            "00001101-0000-1000-8000-00805F9B34FB" to "Serial Port (SPP)",
            "00001105-0000-1000-8000-00805F9B34FB" to "OBEX Object Push",
            "00001106-0000-1000-8000-00805F9B34FB" to "OBEX File Transfer",
            "00001108-0000-1000-8000-00805F9B34FB" to "Headset (HSP)",
            "0000111E-0000-1000-8000-00805F9B34FB" to "Handsfree (HFP)",
            "0000110A-0000-1000-8000-00805F9B34FB" to "Audio Source (A2DP)"
        )

        /**
         * Auswertung: jeder ohne Pairing verbundene (authRequired=false) Classic-Dienst
         * ergibt ein HIGH-Finding; BLE-GATT ohne Pairing ein MEDIUM-Finding mit
         * Dienst-Anzahl als Evidence. Abgelehnte/fehlerhafte Verbindungen ergeben
         * KEINE Findings, sie stehen nur im Log.
         */
        fun probeFindings(device: BluetoothScanSession.BtFound, results: List<ProbeResult>): List<Finding> =
            results.filter { it.connected && !it.authRequired }.map { r ->
                if (device.ble) bleGattFinding(device, r) else exposedServiceFinding(device, r)
            }

        private fun exposedServiceFinding(device: BluetoothScanSession.BtFound, r: ProbeResult): Finding = btFinding(
            target = device.address,
            title = "BT-Dienst ohne Authentifizierung erreichbar: ${r.serviceName}",
            sev = Severity.HIGH,
            desc = "Der Bluetooth-Dienst „${r.serviceName}“ hat eine RFCOMM-Verbindung ohne " +
                "vorheriges Pairing angenommen (Auto-Overtake-Autorisierungstest: Verbindung " +
                "nur geöffnet und sofort geschlossen – keine Datenübertragung).",
            evidence = "MAC ${device.address} · UUID ${r.uuid} · verbunden nach ${r.ms} ms ohne Pairing · " +
                SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.ROOT).format(Date()),
            rec = "Dienst abschalten oder Autorisierung erzwingen (Pairing-Bestätigung/Secure Simple " +
                "Pairing mit Secure Connections); ungenutzte Profile (SPP/OBEX) deaktivieren."
        )

        private fun bleGattFinding(device: BluetoothScanSession.BtFound, r: ProbeResult): Finding = btFinding(
            target = device.address,
            title = "BLE-GATT ohne Pairing erreichbar",
            sev = Severity.MEDIUM,
            desc = "Die GATT-Schnittstelle akzeptiert Verbindungen ohne Pairing/Authentifizierung " +
                "(${r.servicesCount} Dienste erreichbar). Auto-Overtake-Autorisierungstest: nur " +
                "Service-Erkennung, keine Lese-/Schreibzugriffe auf Characteristics.",
            evidence = "MAC ${device.address} · GATT ohne Pairing verbunden · ${r.servicesCount} Dienste · " +
                "${r.ms} ms · " + SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.ROOT).format(Date()),
            rec = "LE Secure Connections/Pairing erzwingen, GATT-Zugriff auf autorisierte Verbindungen " +
                "beschränken (Allowlist), ungenutzte Dienste abschalten."
        )
    }
}
