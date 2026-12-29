package de.trpriv.app.core.web

import de.trpriv.app.data.Severity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Reine Unit-Tests der XSS-Kontext-Klassifikation mit Fake-Body-Strings
 * (kein Netzwerk): JS-/Attribut-/Text-Kontext und Output-Encoding.
 */
class XssContextTest {

    private val m = XssReflectionTester.MARKER_BASE + "tst0"

    @Test
    fun scriptBlockWithJsStringIsCriticalJsContext() {
        val body = "<html><script>var s = \"$m\";</script></html>"
        val c = reflectionContext(body, m)
        assertNotNull(c)
        assertEquals(Severity.CRITICAL, c!!.severity)
        assertTrue(c.label.contains("JS-Kontext"))
        assertTrue(inScriptBlock(body, body.indexOf(m)))
    }

    @Test
    fun eventHandlerAttributeIsCriticalJsContext() {
        val body = "<div onclick=\"alert('$m')\">Klick</div>"
        val c = reflectionContext(body, m)
        assertNotNull(c)
        assertEquals(Severity.CRITICAL, c!!.severity)
        assertTrue(c.label.contains("JS-Kontext"))
    }

    @Test
    fun plainAttributeValueIsHighAttributeContext() {
        val c = reflectionContext("<input value=\"$m\">", m)
        assertNotNull(c)
        assertEquals(Severity.HIGH, c!!.severity)
        assertTrue(c.label.contains("Attribut-Kontext"))
    }

    @Test
    fun scriptSrcAttributeIsAttributeContextNotScriptContent() {
        // Marker im öffnenden <script>-Tag (src-Attribut) → Attribut-Kontext, nicht JS-Content
        val body = "<script src=\"/$m.js\"></script>"
        val c = reflectionContext(body, m)
        assertNotNull(c)
        assertEquals(Severity.HIGH, c!!.severity)
        assertTrue(c.label.contains("Attribut-Kontext"))
    }

    @Test
    fun textBetweenTagsIsMedium() {
        val c = reflectionContext("<html><body>Suche: $m</body></html>", m)
        assertNotNull(c)
        assertEquals(Severity.MEDIUM, c!!.severity)
        assertTrue(c.label.startsWith("Text-Kontext"))
    }

    @Test
    fun encodedReflectionYieldsNoContextButEncodingHint() {
        val body = "<html><body>Suche: $m&lt;&amp;&gt;</body></html>"
        assertTrue(isEncodedReflection(body, m))
        assertNull("Encoding aktiv → kein Finding-Kontext", reflectionContext(body, m))
    }

    @Test
    fun rawReflectionIsNotEncoded() {
        assertFalse(isEncodedReflection("<html><body>Suche: $m<&></body></html>", m))
    }

    @Test
    fun absentMarkerYieldsNoContextAndNoEncoding() {
        assertNull(reflectionContext("ganz ohne Reflektion", m))
        assertFalse(isEncodedReflection("ganz ohne Reflektion", m))
    }

    @Test
    fun markerAfterClosedScriptIsNotJsContext() {
        val body = "<script>var a = 1;</script><p>$m</p>"
        val c = reflectionContext(body, m)
        assertNotNull(c)
        assertEquals(Severity.MEDIUM, c!!.severity)
        assertFalse(inScriptBlock(body, body.indexOf(m)))
    }
}
