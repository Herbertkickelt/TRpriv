package de.trpriv.app.core.bt

import de.trpriv.app.data.Severity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pure Tests der Overtake-Auswertung (probeFindings) mit Fake-Results –
 * KEINE echten Socket-/GATT-Tests (Autorisierungs-Prüfung nur am echten Gerät).
 */
class BtServiceProbeTest {

    private val classic =
        BluetoothScanSession.BtFound("Headset", "AA:BB:CC:00:11:22", rssi = -55)
    private val ble =
        BluetoothScanSession.BtFound("Sensor", "D0:39:72:00:11:22", rssi = -70, ble = true)

    private val spp = "00001101-0000-1000-8000-00805f9b34fb"
    private val obex = "00001105-0000-1000-8000-00805f9b34fb"
    private val hfp = "0000111e-0000-1000-8000-00805f9b34fb"

    @Test
    fun connectedWithoutAuthYieldsHighFindingWithServiceTitle() {
        val results = listOf(
            BtServiceProbe.ProbeResult("Serial Port (SPP)", spp, connected = true, authRequired = false, error = "", ms = 120)
        )
        val findings = BtServiceProbe.probeFindings(classic, results)
        assertEquals(1, findings.size)
        val f = findings.single()
        assertEquals(Severity.HIGH, f.severity)
        assertEquals("BT-Dienst ohne Authentifizierung erreichbar: Serial Port (SPP)", f.title)
        assertEquals(classic.address, f.target)
        assertTrue(f.evidence.contains(classic.address))
        assertTrue(f.evidence.contains(spp))
    }

    @Test
    fun rejectedOrTimedOutConnectionsYieldNoFindings() {
        val results = listOf(
            BtServiceProbe.ProbeResult("Serial Port (SPP)", spp, connected = false, authRequired = true, error = "read failed", ms = 40),
            BtServiceProbe.ProbeResult("OBEX File Transfer", obex, connected = false, authRequired = true, error = "Timeout nach 3s", ms = 3000)
        )
        assertTrue(BtServiceProbe.probeFindings(classic, results).isEmpty())
    }

    @Test
    fun bondedConnectionIsNotAFinding() {
        // verbunden, aber Gerät war bereits gepairt → authRequired=true → kein Finding
        val results = listOf(
            BtServiceProbe.ProbeResult("Handsfree (HFP)", hfp, connected = true, authRequired = true, error = "", ms = 90)
        )
        assertTrue(BtServiceProbe.probeFindings(classic, results).isEmpty())
    }

    @Test
    fun eachExposedServiceProducesItsOwnFinding() {
        val results = listOf(
            BtServiceProbe.ProbeResult("Serial Port (SPP)", spp, connected = true, authRequired = false, error = "", ms = 80),
            BtServiceProbe.ProbeResult("OBEX Object Push", obex, connected = true, authRequired = false, error = "", ms = 110),
            BtServiceProbe.ProbeResult("Headset (HSP)", hfp, connected = false, authRequired = true, error = "refused", ms = 30)
        )
        val findings = BtServiceProbe.probeFindings(classic, results)
        assertEquals(2, findings.size)
        assertEquals(
            listOf(
                "BT-Dienst ohne Authentifizierung erreichbar: Serial Port (SPP)",
                "BT-Dienst ohne Authentifizierung erreichbar: OBEX Object Push"
            ),
            findings.map { it.title }
        )
        assertTrue(findings.all { it.severity == Severity.HIGH })
    }

    @Test
    fun bleConnectedWithoutPairingYieldsMediumFindingWithServiceCount() {
        val results = listOf(
            BtServiceProbe.ProbeResult("BLE GATT", "", connected = true, authRequired = false, error = "", ms = 950, servicesCount = 7)
        )
        val findings = BtServiceProbe.probeFindings(ble, results)
        assertEquals(1, findings.size)
        val f = findings.single()
        assertEquals(Severity.MEDIUM, f.severity)
        assertEquals("BLE-GATT ohne Pairing erreichbar", f.title)
        assertEquals(ble.address, f.target)
        assertTrue(f.evidence.contains("7"))
        assertTrue(f.evidence.contains(ble.address))
    }

    @Test
    fun bleRejectedYieldsNoFinding() {
        val results = listOf(
            BtServiceProbe.ProbeResult("BLE GATT", "", connected = false, authRequired = true, error = "Verbindung abgelehnt", ms = 200)
        )
        assertTrue(BtServiceProbe.probeFindings(ble, results).isEmpty())
    }

    @Test
    fun emptyResultsYieldNoFindings() {
        assertTrue(BtServiceProbe.probeFindings(classic, emptyList()).isEmpty())
    }

    @Test
    fun commonUuidsCoverSpecServices() {
        // sechs Dienste aus der Spezifikation: SPP, OBEX Push, OBEX FTP, HSP, HFP, A2DP
        assertEquals(6, BtServiceProbe.COMMON_UUIDS.size)
        val uuids = BtServiceProbe.COMMON_UUIDS.map { it.first.lowercase() }
        assertTrue(
            uuids.containsAll(
                listOf(
                    spp, obex,
                    "00001106-0000-1000-8000-00805f9b34fb",
                    "00001108-0000-1000-8000-00805f9b34fb",
                    hfp,
                    "0000110a-0000-1000-8000-00805f9b34fb"
                )
            )
        )
        assertEquals(uuids.size, uuids.distinct().size)
    }
}
