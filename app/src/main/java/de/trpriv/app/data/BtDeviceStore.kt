package de.trpriv.app.data

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File

/**
 * Zielgerät der Bluetooth-Watchlist. Merge-Schlüssel ist die MAC ([address]):
 * Beim erneuten Sichern aus einem Scan werden name/rssi/deviceClass/services
 * aktualisiert, die nutzer-editierbaren Felder [alias]/[note] bleiben erhalten.
 */
@Serializable
data class BtDevice(
    val address: String,
    val name: String = "",
    val alias: String = "",
    val note: String = "",
    val rssi: Int = 0,
    val deviceClass: Int = 0,
    val ble: Boolean = false,
    /** Service-UUIDs als CSV (kompakt serialisierbar). */
    val servicesCsv: String = "",
    val savedAt: Long = 0,
    val lastSeen: Long = 0
)

/** Datei-basierte Zielgeräte-Liste des Bluetooth-Pen-Tests (filesDir/bt_devices.json). */
class BtDeviceStore(private val file: File) {

    /** Produktiv-Konstruktor: Standard-Pfad im filesDir der App. */
    constructor(context: Context) : this(
        File(context.applicationContext.filesDir, FILE_NAME)
    )

    private val json = Json { prettyPrint = true; ignoreUnknownKeys = true }
    private val mutex = Mutex()

    private val _devices = MutableStateFlow<List<BtDevice>>(emptyList())
    val devices: StateFlow<List<BtDevice>> = _devices.asStateFlow()

    /** Lädt die Liste von Disk (fehlende Datei = leere Liste) und aktualisiert den State. */
    suspend fun load(): List<BtDevice> = withContext(Dispatchers.IO) {
        val loaded = runCatching {
            if (file.exists()) json.decodeFromString<List<BtDevice>>(file.readText()) else emptyList()
        }.getOrDefault(emptyList())
        _devices.value = dedupe(loaded)
        _devices.value
    }

    /** Ersetzt die komplette Liste (dedupe nach [BtDevice.address]) und persistiert sie. */
    suspend fun save(devices: List<BtDevice>) = mutex.withLock {
        val updated = dedupe(devices)
        withContext(Dispatchers.IO) { file.writeTextAtomic(json.encodeToString(updated)) }
        _devices.value = updated
    }

    /**
     * Fügt ein Gerät hinzu oder verschmilzt es per MAC: Scan-Daten (name/rssi/
     * deviceClass/ble/services) werden aktualisiert, bestehende [BtDevice.alias]/
     * [BtDevice.note] bleiben erhalten (leere Werte überschreiben nichts).
     * Gibt das verschmolzene Gerät zurück.
     */
    suspend fun upsert(device: BtDevice): BtDevice = mutex.withLock {
        val now = System.currentTimeMillis()
        val list = _devices.value
        val idx = list.indexOfFirst { it.address == device.address }
        val merged = if (idx < 0) {
            device.copy(savedAt = now, lastSeen = now)
        } else {
            val existing = list[idx]
            existing.copy(
                name = device.name.ifBlank { existing.name },
                alias = device.alias.ifBlank { existing.alias },
                note = device.note.ifBlank { existing.note },
                rssi = device.rssi,
                deviceClass = if (device.deviceClass != 0) device.deviceClass else existing.deviceClass,
                ble = device.ble,
                servicesCsv = mergeCsv(existing.servicesCsv, device.servicesCsv),
                lastSeen = now
            )
        }
        val updated = if (idx < 0) list + merged
        else list.mapIndexed { i, d -> if (i == idx) merged else d }
        withContext(Dispatchers.IO) { file.writeTextAtomic(json.encodeToString(updated)) }
        _devices.value = updated
        merged
    }

    suspend fun remove(address: String) = mutex.withLock {
        val updated = _devices.value.filter { it.address != address }
        withContext(Dispatchers.IO) { file.writeTextAtomic(json.encodeToString(updated)) }
        _devices.value = updated
    }

    suspend fun clear() = mutex.withLock {
        withContext(Dispatchers.IO) { runCatching { file.delete() } }
        _devices.value = emptyList()
    }

    private fun dedupe(devices: List<BtDevice>): List<BtDevice> = devices.distinctBy { it.address }

    private fun mergeCsv(a: String, b: String): String =
        ((a.split(',') + b.split(','))
            .map { it.trim() }
            .filter { it.isNotBlank() }
            .distinct())
            .joinToString(",")

    companion object {
        const val FILE_NAME = "bt_devices.json"
    }
}
