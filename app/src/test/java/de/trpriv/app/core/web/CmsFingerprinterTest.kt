package de.trpriv.app.core.web

import de.trpriv.app.core.selftest.LocalTestServer
import de.trpriv.app.data.Severity
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * CMS-/Tech-Fingerprint gegen den lokalen Selbsttest-Server:
 * Meta-Generator, X-Powered-By, PHPSESSID-Cookie sowie die Versionssonden
 * readme.html, administrator/manifest.xml und CHANGELOG.txt.
 */
class CmsFingerprinterTest {

    private var port = 0

    @Before
    fun setUp() {
        port = LocalTestServer.start()
    }

    @After
    fun tearDown() {
        LocalTestServer.stop()
    }

    private fun url(path: String) = "http://127.0.0.1:$port$path"

    @Test
    fun detectsWordPressVersionFromMetaGenerator() = runBlocking {
        val logs = mutableListOf<String>()
        val findings = CmsFingerprinter().fingerprint(url("/"), emptyMap()) { logs.add(it) }

        val wp = findings.firstOrNull { it.product == "WordPress" }
        assertTrue("WordPress-Finding erwartet: $findings", wp != null)
        assertEquals("Version aus Meta-Generator", "5.3.2", wp!!.version)
        assertEquals("Version offengelegt → LOW", Severity.LOW, wp.severity)
        assertTrue("Evidence soll den Generator zeigen: ${wp.evidence}", wp.evidence.contains("WordPress 5.3.2"))
        assertTrue(logs.any { it.contains("Meta-Generator") })
    }

    @Test
    fun detectsPhpVersionFromXPoweredByHeader() = runBlocking {
        val findings = CmsFingerprinter().fingerprint(url("/"), emptyMap()) { }

        val php = findings.firstOrNull { it.product == "PHP" }
        assertTrue("PHP-Finding erwartet: $findings", php != null)
        assertEquals("Version aus X-Powered-By", "7.1.33", php!!.version)
        assertEquals(Severity.LOW, php.severity)
        assertTrue("Evidence soll den Header zeigen: ${php.evidence}", php.evidence.contains("X-Powered-By: PHP/7.1.33"))
    }

    @Test
    fun detectsPhpProductFromPhpsessidCookie() = runBlocking {
        val findings = CmsFingerprinter().fingerprint(url("/"), emptyMap()) { }

        val php = findings.firstOrNull { it.product == "PHP" }
        assertTrue("PHP-Finding erwartet: $findings", php != null)
        assertTrue(
            "Evidence soll das PHPSESSID-Cookie nennen (Produkt-Erkennung ohne Version): ${php!!.evidence}",
            php.evidence.contains("PHPSESSID")
        )
    }

    @Test
    fun readmeProbeDetectsWordPressVersion() = runBlocking {
        // Base-URL mit Query: Root-Antwort der SQLi-Route hat keinen Generator/Header/Cookie –
        // die WordPress-Version kommt ausschließlich über die readme.html-Sonde.
        val logs = mutableListOf<String>()
        val findings = CmsFingerprinter().fingerprint(url("/?id=1"), emptyMap()) { logs.add(it) }

        val wp = findings.firstOrNull { it.product == "WordPress" }
        assertTrue("WordPress via readme.html-Sonde erwartet: $findings", wp != null)
        assertEquals("5.3.2", wp!!.version)
        assertEquals(Severity.LOW, wp.severity)
        assertTrue("Evidence soll die Sonde zeigen: ${wp.evidence}", wp.evidence.contains("readme.html"))
        assertTrue(logs.any { it.contains("readme.html") })
    }

    @Test
    fun manifestProbeDetectsJoomla() = runBlocking {
        val findings = CmsFingerprinter().fingerprint(url("/"), emptyMap()) { }

        val joomla = findings.firstOrNull { it.product == "Joomla" }
        assertTrue("Joomla-Finding erwartet: $findings", joomla != null)
        assertEquals("Version aus administrator/manifest.xml", "4.2.9", joomla!!.version)
        assertEquals(Severity.LOW, joomla.severity)
        assertTrue(joomla.evidence.contains("administrator/manifest.xml"))
    }

    @Test
    fun changelogProbeDetectsDrupal() = runBlocking {
        val findings = CmsFingerprinter().fingerprint(url("/"), emptyMap()) { }

        val drupal = findings.firstOrNull { it.product == "Drupal" }
        assertTrue("Drupal-Finding erwartet: $findings", drupal != null)
        assertEquals("Version aus CHANGELOG.txt", "9.4.1", drupal!!.version)
        assertEquals(Severity.LOW, drupal.severity)
        assertTrue(drupal.evidence.contains("CHANGELOG.txt"))
    }

    @Test
    fun noFindingsOn404Url() = runBlocking {
        val logs = mutableListOf<String>()
        val findings = CmsFingerprinter().fingerprint(url("/does-not-exist"), emptyMap()) { logs.add(it) }

        assertTrue("404 → keine Findings: $findings", findings.isEmpty())
        assertTrue(logs.any { it.contains("Keine CMS-/Technologie-Signaturen") })
        assertTrue(logs.any { it.contains("HTTP 404") })
    }

    @Test
    fun toFindingsTitlesAreDeduplicationSafe() {
        val fp = CmsFingerprinter()
        val mapped = fp.toFindings(
            listOf(
                CmsFingerprinter.TechFinding(
                    url = url("/"), product = "WordPress", version = "5.3.2",
                    evidence = "Meta-Generator: WordPress 5.3.2", severity = Severity.LOW
                ),
                CmsFingerprinter.TechFinding(
                    url = url("/"), product = "PHP", version = "7.1.33",
                    evidence = "X-Powered-By: PHP/7.1.33", severity = Severity.LOW
                )
            )
        )
        assertEquals(2, mapped.size)
        assertTrue("Titel muss das Produkt enthalten (Dedupe über target+title): ${mapped[0].title}",
            mapped[0].title.contains("WordPress"))
        assertTrue(mapped[1].title.contains("PHP"))
        assertTrue(mapped[0].title != mapped[1].title)
        assertTrue("Ziel ist der Host: ${mapped[0].target}", mapped.all { it.target == "127.0.0.1" })
    }

    @Test
    fun signaturesBuildExploitDbLines() {
        val fp = CmsFingerprinter()
        val sigs = fp.signatures(
            listOf(
                CmsFingerprinter.TechFinding(
                    url = url("/"), product = "WordPress", version = "5.3.2",
                    evidence = "…", severity = Severity.LOW
                ),
                CmsFingerprinter.TechFinding(
                    url = url("/"), product = "Laravel", version = "",
                    evidence = "…", severity = Severity.INFO
                )
            )
        )
        assertTrue("Signatur mit Version: $sigs", sigs.contains("http: WordPress 5.3.2"))
        assertTrue("Signatur ohne Version: $sigs", sigs.contains("http: Laravel"))
    }
}
