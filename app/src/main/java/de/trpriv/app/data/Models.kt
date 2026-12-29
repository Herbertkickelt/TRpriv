package de.trpriv.app.data

import kotlinx.serialization.Serializable
import java.time.LocalDate

@Serializable
enum class Severity { CRITICAL, HIGH, MEDIUM, LOW, INFO }

enum class CampaignStatus { DRAFT, ACTIVE, REPORTED }

enum class FindingStatus { OPEN, FIXED, VERIFIED }

/**
 * Freigabe-Dokumentation eines Engagements (Rules of Engagement).
 * Der Authorization-Lock prüft [isActive], bevor aktive Maßnahmen erlaubt werden.
 */
@Serializable
data class Authorization(
    var authorizedBy: String = "",
    var authorizationRef: String = "",
    var validFrom: String = "",
    var validUntil: String = "",
    var rulesOfEngagement: List<String> = emptyList()
) {
    private fun date(s: String): LocalDate? =
        if (s.isBlank()) null else runCatching { LocalDate.parse(s) }.getOrNull()

    /** Aktive Maßnahmen nur mit dokumentierter, zeitlich gültiger Freigabe. */
    fun isActive(now: LocalDate = LocalDate.now()): Boolean {
        if (authorizedBy.isBlank() || authorizationRef.isBlank()) return false
        val from = date(validFrom)
        val until = date(validUntil)
        if (from != null && now.isBefore(from)) return false
        if (until != null && now.isAfter(until)) return false
        return true
    }
}

@Serializable
data class Target(
    val id: String,
    var label: String = "",
    var host: String = "",
    var ports: String = DEFAULT_PORTS
) {
    companion object {
        const val DEFAULT_PORTS = "22,80,443,3389,8080"
    }
}

@Serializable
data class PortInfo(
    val port: Int,
    val state: String = "open",
    val service: String = "unknown",
    val banner: String = ""
)

@Serializable
data class HttpInfo(
    val url: String,
    val status: Int = 0,
    val server: String = "",
    val title: String = "",
    val headers: Map<String, String> = emptyMap()
)

@Serializable
data class ScanResult(
    val targetId: String,
    val host: String,
    val timestamp: Long,
    val ports: List<PortInfo> = emptyList(),
    val http: List<HttpInfo> = emptyList(),
    val durationMs: Long = 0
)

@Serializable
data class Finding(
    val id: String,
    val target: String,
    val title: String,
    var severity: Severity = Severity.INFO,
    var description: String = "",
    var evidence: String = "",
    var recommendation: String = "",
    val createdAt: Long = 0,
    var status: String = FindingStatus.OPEN.name,
    var cvss: Double = 0.0,
    var cvssVector: String = ""
)

@Serializable
data class Campaign(
    val id: String,
    var name: String = "",
    var client: String = "",
    var authorization: Authorization = Authorization(),
    var targets: List<Target> = emptyList(),
    var results: List<ScanResult> = emptyList(),
    var findings: List<Finding> = emptyList(),
    val createdAt: Long = 0,
    var status: String = CampaignStatus.DRAFT.name
)
