package de.trpriv.app.data

import java.io.File
import kotlin.io.path.createTempDirectory
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Unit-Tests für die Zielgeräte-Liste (File-basiert, daher ohne Robolectric). */
class BtDeviceStoreTest {

    private fun tempFile(): File =
        File(createTempDirectory("btdevice-store").toFile(), BtDeviceStore.FILE_NAME)

    @Test
    fun roundtripUpsertAndLoadPersistFile() = runBlocking {
        val file = tempFile()
        val store = BtDeviceStore(file)
        store.upsert(BtDevice(address = "AA:11:22:33:44:55", name = "Sensor A", ble = true, servicesCsv = "0000180a-0000-1000-8000-00805f9b34fb"))
        store.upsert(BtDevice(address = "BB:11:22:33:44:55", name = "Headset"))
        assertEquals(2, store.devices.value.size)

        // Neuer Store auf derselben Datei (Persistenz-Prüfung)
        val second = BtDeviceStore(file)
        val loaded = second.load()
        assertEquals(2, loaded.size)
        assertEquals("Sensor A", loaded.first { it.address == "AA:11:22:33:44:55" }.name)
        assertEquals("Headset", loaded.first { it.address == "BB:11:22:33:44:55" }.name)
    }

    @Test
    fun upsertMergesByAddressAndKeepsAliasAndNote() = runBlocking {
        val store = BtDeviceStore(tempFile())
        store.upsert(
            BtDevice(
                address = "AA:11:22:33:44:55", name = "Alter Name", rssi = -90,
                deviceClass = 0x2A040C, servicesCsv = "00001108-0000-1000-8000-00805f9b34fb",
                alias = "Büro-Headset", note = "3. OG"
            )
        )
        assertEquals(1, store.devices.value.size)

        // erneutes Sichern aus Scan: Scan-Daten aktualisieren, alias/note bleiben
        val merged = store.upsert(
            BtDevice(
                address = "AA:11:22:33:44:55", name = "Neuer Name", rssi = -50,
                deviceClass = 0, ble = false, servicesCsv = "0000111e-0000-1000-8000-00805f9b34fb"
            )
        )
        assertEquals(1, store.devices.value.size)
        val d = store.devices.value.single()
        assertEquals("Neuer Name", d.name)
        assertEquals("Büro-Headset", d.alias)
        assertEquals("3. OG", d.note)
        assertEquals(-50, d.rssi)
        assertEquals(0x2A040C, d.deviceClass) // 0 überschreibt bestehende Klasse nicht
        assertTrue(d.servicesCsv.contains("00001108"))
        assertTrue(d.servicesCsv.contains("0000111e"))
        assertEquals(merged.address, d.address)
        assertTrue(d.lastSeen >= merged.savedAt)
    }

    @Test
    fun removeDeletesOnlyTargetDevice() = runBlocking {
        val file = tempFile()
        val store = BtDeviceStore(file)
        store.upsert(BtDevice("AA:11:22:33:44:55", name = "A"))
        store.upsert(BtDevice("BB:11:22:33:44:55", name = "B"))
        store.remove("AA:11:22:33:44:55")
        assertEquals(listOf("BB:11:22:33:44:55"), store.devices.value.map { it.address })

        // auch persistiert
        val reloaded = BtDeviceStore(file)
        assertEquals(listOf("BB:11:22:33:44:55"), reloaded.load().map { it.address })
    }

    @Test
    fun saveReplacesListWithDedupeAndClearEmpties() = runBlocking {
        val store = BtDeviceStore(tempFile())
        val dev = BtDevice("AA:11:22:33:44:55", name = "A", alias = "Ziel 1")
        store.save(listOf(dev, dev.copy(name = "Duplikat")))
        assertEquals(1, store.devices.value.size)
        assertEquals("Ziel 1", store.devices.value.single().alias)

        store.clear()
        assertEquals(0, store.devices.value.size)
        assertEquals(0, store.load().size)
    }
}
