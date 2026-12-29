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

/** Datei-basierte Persistenz für Kampagnen (filesDir/campaigns.json). */
class CampaignStore(context: Context) {

    private val file = File(context.filesDir, "campaigns.json")
    private val json = Json { prettyPrint = true; ignoreUnknownKeys = true }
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

    private suspend fun persist(list: List<Campaign>) = withContext(Dispatchers.IO) {
        file.writeText(json.encodeToString(list))
        _campaigns.value = list
    }
}
