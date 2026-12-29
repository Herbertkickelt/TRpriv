package de.trpriv.app.core.bt

import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.os.ParcelUuid
import androidx.core.content.ContextCompat
import de.trpriv.app.data.Finding
import de.trpriv.app.data.Severity
import java.util.UUID
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/**
 * Bluetooth Pen-Test: klassische Discovery + BLE-Scan, Ergebnisse mit
 * Name, MAC, RSSI, Geräteklassifizierung und Service-UUIDs.
 * Für autorisierte Engagements und die Prüfung des eigenen Geräts.
 */
class BluetoothScanSession(private val context: Context) {

    data class BtFound(
        val name: String,
        val address: String,
        val rssi: Int = 0,
        val deviceClass: Int = 0,
        val ble: Boolean = false,
        val uuids: List<String> = emptyList()
    )

    private val _found = MutableStateFlow<List<BtFound>>(emptyList())
    val found: StateFlow<List<BtFound>> = _found

    private val _status = MutableStateFlow("")
    val status: MutableStateFlow<String> = _status

    private var receiver: BroadcastReceiver? = null
    private var bleCallback: ScanCallback? = null

    /** Zeile fürs Pattern-Matching der BT-Exploit-DB. */
    fun matchLine(f: BtFound): String =
        "name=${f.name}|mac=${f.address}|class=${f.deviceClass}|" +
            "uuids=${f.uuids.joinToString(",")}|ble=${if (f.ble) "yes" else "no"}"

    fun adapter(): BluetoothAdapter? =
        (context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter

    /** Fehlende Laufzeit-Berechtigungen (Android 12+: SCAN/CONNECT; darunter: Location). */
    fun missingPermissions(): List<String> {
        val wanted = if (Build.VERSION.SDK_INT >= 31) {
            listOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
        } else {
            listOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }
        return wanted.filter {
            ContextCompat.checkSelfPermission(context, it) != PackageManager.PERMISSION_GRANTED
        }
    }

    fun startClassic() {
        val a = adapter() ?: run { _status.value = "Kein Bluetooth-Adapter vorhanden."; return }
        if (!a.isEnabled) { _status.value = "Bluetooth ist ausgeschaltet."; return }
        stopClassic()
        val r = object : BroadcastReceiver() {
            @Suppress("DEPRECATION")
            override fun onReceive(c: Context?, i: Intent?) {
                when (i?.action) {
                    BluetoothDevice_ACTION_FOUND -> {
                        val d = i.getParcelableExtra<android.bluetooth.BluetoothDevice>(BluetoothDevice_EXTRA_DEVICE)
                            ?: return
                        val addr = runCatching { d.address }.getOrNull() ?: return
                        val name = runCatching { d.name }.getOrNull().orEmpty()
                        val cls = runCatching { d.bluetoothClass?.deviceClass }.getOrNull() ?: 0
                        val uuids = runCatching {
                            d.uuids?.map { (it as ParcelUuid).uuid.toString() }.orEmpty()
                        }.getOrDefault(emptyList())
                        val rssi = i.getShortExtra(BluetoothDevice_EXTRA_RSSI, 0).toInt()
                        add(BtFound(name, addr, rssi, cls, ble = false, uuids = uuids))
                    }
                    BluetoothAdapter.ACTION_DISCOVERY_FINISHED ->
                        _status.value = "Discovery abgeschlossen (${_found.value.size} Geräte)."
                }
            }
        }
        val filter = IntentFilter(BluetoothDevice_ACTION_FOUND)
        filter.addAction(BluetoothAdapter.ACTION_DISCOVERY_FINISHED)
        context.registerReceiver(r, filter)
        receiver = r
        runCatching { a.startDiscovery() }
            .onSuccess { _status.value = "Classic-Discovery läuft …" }
            .onFailure { _status.value = "Discovery-Start fehlgeschlagen: ${it.message ?: it.javaClass.simpleName}" }
    }

    fun startBle(durationMs: Long = 10_000) {
        val a = adapter() ?: run { _status.value = "Kein Bluetooth-Adapter vorhanden."; return }
        val scanner = runCatching { a.bluetoothLeScanner }.getOrNull()
            ?: run { _status.value = "BLE-Scanner nicht verfügbar."; return }
        stopBle()
        val cb = object : ScanCallback() {
            @Suppress("DEPRECATION")
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                val d = result.device ?: return
                val addr = runCatching { d.address }.getOrNull() ?: return
                val name = runCatching {
                    d.name ?: result.scanRecord?.deviceName
                }.getOrNull().orEmpty()
                val uuids = runCatching {
                    result.scanRecord?.serviceUuids?.map { it.uuid.toString() }.orEmpty()
                }.getOrDefault(emptyList())
                add(BtFound(name, addr, result.rssi, 0, ble = true, uuids = uuids))
            }
        }
        bleCallback = cb
        runCatching { scanner.startScan(cb) }
            .onSuccess { _status.value = "BLE-Scan läuft (${durationMs / 1000}s) …" }
        // BLE endet zeitgesteuert; Discovery läuft daneben unabhängig weiter.
        android.os.Handler(android.os.Looper.getMainLooper()).postDelayed({
            if (bleCallback === cb) stopBle()
        }, durationMs)
    }

    fun stop() {
        stopClassic()
        stopBle()
    }

    private fun stopClassic() {
        runCatching { adapter()?.cancelDiscovery() }
        receiver?.let { runCatching { context.unregisterReceiver(it) } }
        receiver = null
    }

    private fun stopBle() {
        val cb = bleCallback ?: return
        runCatching { adapter()?.bluetoothLeScanner?.stopScan(cb) }
        bleCallback = null
    }

    @Synchronized
    private fun add(f: BtFound) {
        _found.value = merge(_found.value, f)
    }

    private fun merge(existing: List<BtFound>, f: BtFound): List<BtFound> {
        val idx = existing.indexOfFirst { it.address == f.address && it.ble == f.ble }
        return when {
            idx < 0 -> existing + f
            else -> existing.mapIndexed { i, e ->
                if (i == idx) e.copy(
                    name = f.name.ifBlank { e.name },
                    rssi = f.rssi,
                    deviceClass = if (f.deviceClass != 0) f.deviceClass else e.deviceClass,
                    uuids = (e.uuids + f.uuids).distinct()
                ) else e
            }
        }
    }
}

// Konstanten lokal (vermeiden veraltete Getter-Referenzen an anderer Stelle)
private const val BluetoothDevice_ACTION_FOUND = android.bluetooth.BluetoothDevice.ACTION_FOUND
private const val BluetoothDevice_EXTRA_DEVICE = android.bluetooth.BluetoothDevice.EXTRA_DEVICE
private const val BluetoothDevice_EXTRA_RSSI = android.bluetooth.BluetoothDevice.EXTRA_RSSI

/** BT-spezifische Feststellung für Engagements. */
fun btFinding(target: String, title: String, sev: Severity, desc: String, evidence: String, rec: String) = Finding(
    id = UUID.randomUUID().toString(),
    target = target,
    title = title,
    severity = sev,
    description = desc,
    evidence = evidence,
    recommendation = rec,
    createdAt = System.currentTimeMillis()
)
