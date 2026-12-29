package de.trpriv.app.core.report

import de.trpriv.app.data.Severity

/** CVSS 3.1 Base-Score (vollständige Formel) mit Vector-String. */
object Cvss31 {

    enum class AV(val label: String, val weight: Double) {
        NETWORK("Netzwerk", 0.85), ADJACENT("Angrenzend", 0.62),
        LOCAL("Lokal", 0.55), PHYSICAL("Physisch", 0.2)
    }

    enum class AC(val label: String, val weight: Double) {
        LOW("Niedrig", 0.77), HIGH("Hoch", 0.44)
    }

    enum class PR(val label: String, val weightU: Double, val weightC: Double) {
        NONE("Keine", 0.85, 0.85), LOW("Niedrig", 0.62, 0.68), HIGH("Hoch", 0.27, 0.5)
    }

    enum class UI(val label: String, val weight: Double) {
        NONE("Keine", 0.85), REQUIRED("Erforderlich", 0.62)
    }

    enum class SCOPE(val label: String) {
        UNCHANGED("Unverändert"), CHANGED("Verändert")
    }

    enum class CIA(val label: String, val weight: Double) {
        HIGH("Hoch", 0.56), LOW("Niedrig", 0.22), NONE("Keine", 0.0)
    }

    data class Metrics(
        val av: AV = AV.NETWORK,
        val ac: AC = AC.LOW,
        val pr: PR = PR.NONE,
        val ui: UI = UI.NONE,
        val scope: SCOPE = SCOPE.UNCHANGED,
        val c: CIA = CIA.HIGH,
        val i: CIA = CIA.HIGH,
        val a: CIA = CIA.NONE
    )

    fun score(m: Metrics): Double {
        val prWeight = if (m.scope == SCOPE.CHANGED) m.pr.weightC else m.pr.weightU
        val iss = 1 - (1 - m.c.weight) * (1 - m.i.weight) * (1 - m.a.weight)
        val impact = if (m.scope == SCOPE.UNCHANGED) 6.42 * iss
        else 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15.0)
        val exploitability = 8.22 * m.av.weight * m.ac.weight * prWeight * m.ui.weight
        if (impact <= 0) return 0.0
        val raw = if (m.scope == SCOPE.UNCHANGED) impact + exploitability
        else 1.08 * (impact + exploitability)
        return minOf(roundUp(raw), 10.0)
    }

    private fun roundUp(x: Double): Double = kotlin.math.ceil(x * 10.0) / 10.0

    fun vector(m: Metrics): String =
        "CVSS:3.1/AV:${m.av.name.first()}/AC:${m.ac.name.first()}/PR:${m.pr.name.first()}" +
            "/UI:${m.ui.name.first()}/S:${if (m.scope == SCOPE.CHANGED) 'C' else 'U'}" +
            "/C:${m.c.name.first()}/I:${m.i.name.first()}/A:${m.a.name.first()}"

    fun severityOf(score: Double): Severity = when {
        score >= 9.0 -> Severity.CRITICAL
        score >= 7.0 -> Severity.HIGH
        score >= 4.0 -> Severity.MEDIUM
        score > 0.0 -> Severity.LOW
        else -> Severity.INFO
    }

    fun parse(vector: String): Metrics? {
        if (!vector.startsWith("CVSS:")) return null
        val map = vector.split('/').drop(1).mapNotNull {
            val idx = it.indexOf(':')
            if (idx > 0) it.substring(0, idx) to it.substring(idx + 1) else null
        }.toMap()
        return runCatching {
            Metrics(
                av = AV.entries.first { it.name.first().toString() == map["AV"] },
                ac = AC.entries.first { it.name.first().toString() == map["AC"] },
                pr = PR.entries.first { it.name.first().toString() == map["PR"] },
                ui = UI.entries.first { it.name.first().toString() == map["UI"] },
                scope = if (map["S"] == "C") SCOPE.CHANGED else SCOPE.UNCHANGED,
                c = CIA.entries.first { it.name.first().toString() == map["C"] },
                i = CIA.entries.first { it.name.first().toString() == map["I"] },
                a = CIA.entries.first { it.name.first().toString() == map["A"] }
            )
        }.getOrNull()
    }
}
