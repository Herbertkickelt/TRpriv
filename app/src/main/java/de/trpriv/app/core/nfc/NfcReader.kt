package de.trpriv.app.core.nfc

import android.app.Activity
import android.content.Intent
import android.nfc.NdefMessage
import android.nfc.NdefRecord
import android.nfc.NfcAdapter
import android.nfc.Tag
import de.trpriv.app.data.NfcTag
import java.util.UUID

/** Liest erfasste NFC-Tags aus einem Intent: UID, Tech-Liste und NDEF-Text. */
object NfcReader {

    private val TAG_ACTIONS = setOf(
        NfcAdapter.ACTION_TAG_DISCOVERED,
        NfcAdapter.ACTION_TECH_DISCOVERED,
        NfcAdapter.ACTION_NDEF_DISCOVERED
    )

    fun isTagIntent(intent: Intent?): Boolean =
        intent?.action in TAG_ACTIONS

    @Suppress("DEPRECATION")
    fun read(intent: Intent): NfcTag? {
        val tag = intent.getParcelableExtra<Tag>(NfcAdapter.EXTRA_TAG) ?: return null
        val uid = tag.id?.joinToString("") { "%02X".format(it) }.orEmpty()
        if (uid.isBlank()) return null
        val techs = tag.techList.joinToString(",")

        val ndef = when (intent.action) {
            NfcAdapter.ACTION_NDEF_DISCOVERED -> {
                val raw = intent.getParcelableArrayExtra(NfcAdapter.EXTRA_NDEF_MESSAGES)
                raw?.mapNotNull { it as? NdefMessage }.orEmpty().flatMap { it.records.toList() }
                    .mapNotNull { decodeRecord(it) }.joinToString(" | ")
            }
            else -> runCatching { readTagNdef(tag) }.getOrDefault("")
        }
        return NfcTag(
            id = UUID.randomUUID().toString(),
            uid = uid,
            techs = techs,
            ndefText = ndef,
            timestamp = System.currentTimeMillis()
        )
    }

    @Suppress("DEPRECATION")
    private fun readTagNdef(tag: Tag): String {
        val ndef = tag.let { android.nfc.tech.Ndef.get(it) } ?: return ""
        val msg = runCatching { ndef.cachedNdefMessage }.getOrNull() ?: return ""
        return msg.records.toList().mapNotNull { decodeRecord(it) }.joinToString(" | ")
    }

    private fun decodeRecord(r: NdefRecord): String? {
        val payload = r.payload ?: return null
        if (r.tnf == NdefRecord.TNF_WELL_KNOWN &&
            r.type.contentEquals(NdefRecord.RTD_TEXT)
        ) {
            return runCatching {
                val status = payload[0].toInt()
                val len = status and 0x3F
                val enc = if (status and 0x80 != 0) Charsets.UTF_16 else Charsets.US_ASCII
                String(payload, 1, minOf(len, payload.size - 1), enc).trim().take(200)
            }.getOrNull()
        }
        // Andere Record-Typen: Rohdaten als Vorschau
        return String(payload, Charsets.UTF_8).trim().take(120).ifBlank { null }
    }
}
