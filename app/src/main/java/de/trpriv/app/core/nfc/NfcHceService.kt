package de.trpriv.app.core.nfc

import android.os.Bundle
import android.nfc.cardemulation.HostApduService

/**
 * HCE-Dienst: antwortet auf SELECT/eigene APDUs mit den Bytes des in
 * [NfcEmulationStore] hinterlegten Tags (UID + optional NDEF-Text).
 * AID: F222222222 (privater Bereich, siehe res/xml/apduservice.xml).
 */
class NfcHceService : HostApduService() {

    override fun processCommandApdu(apdu: ByteArray?, extras: Bundle?): ByteArray {
        if (apdu == null || apdu.size < 2) return STATUS_FAILED_BYTES
        val isSelect = apdu[1] == 0xA4.toByte() // INS SELECT (ISO 7816-4)
        val payload = NfcEmulationStore.payload()
        if (payload.isEmpty()) return STATUS_FAILED_BYTES
        return payload + byteArrayOf(0x90.toByte(), 0x00)
    }

    override fun onDeactivated(reason: Int) {
        // nichts zu tun – Payload bleibt aktiv bis zur Abwahl im Screen
    }

    private companion object {
        val STATUS_FAILED_BYTES = byteArrayOf(0x6D.toByte(), 0x00)
    }
}
