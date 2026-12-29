package de.trpriv.app.data

import android.content.Context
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
import java.io.File

/** Datei-basierte Speicherung erfasster NFC-Tags (filesDir/nfc_tags.json). */
class NfcTagStore(context: Context) {

    private val file = File(context.applicationContext.filesDir, "nfc_tags.json")
    private val json = Json { prettyPrint = true; ignoreUnknownKeys = true }
    private val mutex = Mutex()

    private val _tags = MutableStateFlow<List<NfcTag>>(emptyList())
    val tags: StateFlow<List<NfcTag>> = _tags.asStateFlow()

    suspend fun load() = withContext(Dispatchers.IO) {
        val loaded = runCatching {
            if (file.exists()) json.decodeFromString<List<NfcTag>>(file.readText()) else emptyList()
        }.getOrDefault(emptyList())
        _tags.value = loaded
    }

    suspend fun capture(tag: NfcTag) = mutex.withLock {
        // Dedupe: gleiche UID innerhalb von 2 Sekunden nicht doppelt
        val list = _tags.value
        if (list.any { it.uid == tag.uid && System.currentTimeMillis() - it.timestamp < 2000 }) return@withLock
        val updated = listOf(tag) + list
        withContext(Dispatchers.IO) { file.writeText(json.encodeToString(updated)) }
        _tags.value = updated
    }

    suspend fun delete(id: String) = mutex.withLock {
        val updated = _tags.value.filter { it.id != id }
        withContext(Dispatchers.IO) { file.writeText(json.encodeToString(updated)) }
        _tags.value = updated
    }
}
