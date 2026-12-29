package de.trpriv.app.core.automation

import de.trpriv.app.data.Campaign
import de.trpriv.app.data.Finding
import de.trpriv.app.data.Severity
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AuditPipelineTest {

    private fun f(target: String, title: String) = Finding(
        id = "$target|$title", target = target, title = title,
        severity = Severity.MEDIUM, createdAt = 0
    )

    @Test
    fun mergeNewDeduplicatesByTargetAndTitle() {
        val existing = listOf(f("h:22", "SSH exponiert"))
        val candidates = listOf(
            f("h:22", "SSH exponiert"),      // Duplikat
            f("h:22", "Redis ohne Auth"),    // neu
            f("h:80", "SSH exponiert")       // anderes Ziel → neu
        )
        val merged = AuditPipeline.mergeNew(existing, candidates)
        assertEquals(2, merged.size)
        assertTrue(merged.any { it.title == "Redis ohne Auth" })
        assertTrue(merged.any { it.target == "h:80" })
    }

    @Test
    fun campaignAutoRescanHoursSurvivesSerialization() {
        val json = Json { ignoreUnknownKeys = true }
        val campaign = Campaign(id = "c1", name = "Auto", autoRescanHours = 24)
        val decoded = json.decodeFromString<Campaign>(json.encodeToString(campaign))
        assertEquals(24, decoded.autoRescanHours)

        // Alte Bestandsdaten ohne das Feld müssen weiter laden (Default 0).
        val legacy = """{"id":"c2","createdAt":0}"""
        assertEquals(0, json.decodeFromString<Campaign>(legacy).autoRescanHours)
    }
}
