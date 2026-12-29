package de.trpriv.app.core.recon

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PortScannerTest {

    @Test
    fun blankPortsFallBackToTopPorts() {
        val ports = PortScanner.parsePorts("")
        assertTrue("Leere Angabe muss Top-Ports liefern", ports.size >= 100)
        assertTrue(ports.contains(22))
        assertTrue(ports.contains(80))
        assertTrue(ports.contains(443))
        assertTrue(ports.contains(8123)) // Selbsttest-Server-Port
        assertTrue(ports.contains(6379)) // Redis
        assertTrue(ports.contains(3389)) // RDP
        assertTrue("Sortiert und dedupliziert", ports == ports.distinct().sorted())
    }

    @Test
    fun explicitSpecStillWorks() {
        assertEquals(listOf(80, 443), PortScanner.parsePorts("80,443"))
        assertEquals((1..100).toList(), PortScanner.parsePorts("1-100"))
    }
}
