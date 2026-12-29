package de.trpriv.app.core.nfc

import de.trpriv.app.data.NfcTag

/**
 * In-Memory-Payload für die NFC-Emulation (HCE). Der Service antwortet auf
 * APDUs mit den Bytes des zuletzt gewählten Tags (Standard: UID).
 *
 * Wichtige Grenze der Android-Öffentlichen-API: Die UID eines Tags kann auf
 * den meisten Geräten NICHT gefälscht werden – die Emulation läuft auf der
 * APDU-/Datenebene (ISO-DEP, eigener AID). Für UID-Klonen bräuchte es
 * herstellerspezifische Features oder Proxys (Proxmark/Flipper).
 */
object NfcEmulationStore {

    @Volatile
    var activeUidHex: String = ""

    @Volatile
    var activeNdefText: String = ""

    /** Payload in Bytes: UID (ggf. + NDEF-Text), wie sie per APDU geliefert wird. */
    fun payload(): ByteArray {
        val uidBytes = activeUidHex.chunked(2).mapNotNull { it.toIntOrNull(16)?.toByte() }.toByteArray()
        val textBytes = if (activeNdefText.isBlank()) ByteArray(0)
        else activeNdefText.toByteArray(Charsets.UTF_8).take(200).toByteArray()
        return uidBytes + byteArrayOf(0x00.toByte()) + textBytes
    }

    fun clear() {
        activeUidHex = ""
        activeNdefText = ""
    }
}
