package de.trpriv.app.data

import android.content.Context
import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException

/** Ergebnis eines Backup-Imports: übernommene Kampagnen gesamt, davon aktualisierte Bestehende. */
data class BackupImportResult(val imported: Int, val updated: Int) {
    override fun toString(): String = "$imported Kampagnen importiert ($updated aktualisiert)"
}

/** Datei-basierte Persistenz für Kampagnen (filesDir/campaigns.json) + Backup-Export/Import. */
class CampaignStore(context: Context) {

    private val appContext = context.applicationContext
    private val file = File(appContext.filesDir, "campaigns.json")
    private val mutex = Mutex()

    private val _campaigns = MutableStateFlow<List<Campaign>>(emptyList())
    val campaigns: StateFlow<List<Campaign>> = _campaigns.asStateFlow()

    suspend fun load() = withContext(Dispatchers.IO) {
        val loaded = runCatching {
            if (file.exists()) json.decodeFromString<List<Campaign>>(file.readText()) else emptyList()
        }.getOrDefault(emptyList())
        _campaigns.value = loaded
    }

    suspend fun save(campaign: Campaign) = mutex.withLock {
        val list = _campaigns.value.toMutableList()
        val idx = list.indexOfFirst { it.id == campaign.id }
        if (idx >= 0) list[idx] = campaign else list.add(0, campaign)
        persist(list)
    }

    suspend fun delete(id: String) = mutex.withLock {
        persist(_campaigns.value.filter { it.id != id })
    }

    // ------------------------------------------------------------------ Backup / Restore

    /**
     * Exportiert alle Kampagnen (inkl. Ziele, Scans, Findings, Autorisierung) als JSON
     * in die per SAF gewählte Datei. Rückgabe: Anzahl exportierter Kampagnen.
     * Wirft [IOException], wenn das Ziel nicht beschreibbar ist.
     */
    suspend fun exportBackup(uri: Uri): Int = withContext(Dispatchers.IO) {
        val list = _campaigns.value
        val out = appContext.contentResolver.openOutputStream(uri, "wt")
            ?: throw IOException("Ziel ist nicht beschreibbar: $uri")
        out.use { it.write(encodeBackup(list).toByteArray(Charsets.UTF_8)) }
        list.size
    }

    /**
     * Importiert ein Backup aus der per SAF gewählten Datei: liest den Text (max. 5 MB),
     * validiert und dekodiert ihn ([decodeBackup]) und verschmilzt die Kampagnen per ID
     * mit dem Bestand ([mergeCampaigns]). Rückgabe: Import-Zusammenfassung.
     */
    suspend fun importBackup(uri: Uri): BackupImportResult = withContext(Dispatchers.IO) {
        val bytes = appContext.contentResolver.openInputStream(uri)
            ?.use { input ->
                val buffer = ByteArray(64 * 1024)
                val sink = ByteArrayOutputStream()
                var total = 0
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    total += n
                    if (total > MAX_IMPORT_BYTES) {
                        throw IllegalArgumentException("Backup-Datei zu groß (max. 5 MB).")
                    }
                    sink.write(buffer, 0, n)
                }
                sink.toByteArray()
            }
            ?: throw IOException("Backup-Datei nicht lesbar: $uri")
        importFromText(String(bytes, Charsets.UTF_8))
    }

    /** Import aus Roh-Text (gleiche Validierung/Merge wie [importBackup]) – direkt testbar. */
    suspend fun importFromText(text: String): BackupImportResult = mutex.withLock {
        val imported = decodeBackup(text)
        val existing = _campaigns.value
        val merged = mergeCampaigns(existing, imported)
        persist(merged)
        BackupImportResult(
            imported = imported.size,
            updated = imported.count { imp -> existing.any { it.id == imp.id } }
        )
    }

    private suspend fun persist(list: List<Campaign>) = withContext(Dispatchers.IO) {
        file.writeTextAtomic(json.encodeToString(list))
        _campaigns.value = list
    }

    companion object {
        /** Obergrenze eines Import-Backups: 5 MB (Zeichen/Bytes) – wie Exploit-Db-Import. */
        const val MAX_IMPORT_BYTES = 5_000_000

        private val json = Json { prettyPrint = true; ignoreUnknownKeys = true }

        /** Backup-JSON erzeugen (pure Funktion, Roundtrip-testbar). */
        fun encodeBackup(campaigns: List<Campaign>): String = json.encodeToString(campaigns)

        /**
         * Backup-Text dekodieren und validieren – wirft [IllegalArgumentException]
         * mit Klartext-Meldung bei ungültigem JSON, leerer Liste oder Einträgen
         * ohne id/name (Muster wie ExploitDb.importFromUrl).
         */
        fun decodeBackup(text: String): List<Campaign> {
            val imported = runCatching { json.decodeFromString<List<Campaign>>(text) }
                .getOrElse {
                    throw IllegalArgumentException("Ungültiges Backup-Format (Liste von Kampagnen erwartet).")
                }
            require(imported.isNotEmpty()) { "Backup enthält keine Kampagnen." }
            require(imported.all { it.id.isNotBlank() && it.name.isNotBlank() }) {
                "Kampagnen ohne id/name vorhanden – Import abgelehnt."
            }
            return imported
        }

        /**
         * Merge-Strategie (pure Funktion): importierte Kampagnen ersetzen Bestehende
         * per ID an deren Position; nicht enthaltene Bestehende bleiben unverändert;
         * neue IDs werden vorne ergänzt (analog zum Exploit-Db-Merge, nur
         * kampagnengerecht: die Reihenfolge des Bestands bleibt stabil).
         */
        fun mergeCampaigns(existing: List<Campaign>, imported: List<Campaign>): List<Campaign> {
            val importedById = imported.associateBy { it.id }
            val kept = existing.filter { it.id !in importedById }
            val updated = existing.filter { it.id in importedById }.map { importedById.getValue(it.id) }
            val fresh = imported.filter { imp -> existing.none { it.id == imp.id } }
            return fresh + updated + kept
        }
    }
}
