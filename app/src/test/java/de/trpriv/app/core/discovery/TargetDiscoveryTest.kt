package de.trpriv.app.core.discovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TargetDiscoveryTest {

    @Test
    fun nmapDiscoveryParsingExtractsIpsWithAndWithoutReverseDns() {
        val output = """
            Starting Nmap 7.94 ( https://nmap.org )
            Nmap scan report for fritz.box (192.168.1.1)
            Host is up (0.0011s latency).
            Nmap scan report for 192.168.1.42
            Host is up (0.0042s latency).
            Nmap scan report for android-abc123 (192.168.1.42)
            Nmap done: 256 IP addresses (3 hosts up) scanned
        """.trimIndent()

        val found = TargetDiscovery.parseNmapDiscovery(output)
        // Dedupe: 192.168.1.42 erscheint zweimal (ohne DNS + mit DNS), aber nur 3 eindeutige IPs
        assertEquals(listOf("192.168.1.1", "192.168.1.42"), found)
    }

    @Test
    fun discoveryCommandContainsCidrAndPingFlags() {
        val cmd = TargetDiscovery.nmapDiscoveryCommand("10.0.0.0/24")
        assertTrue(cmd.contains("10.0.0.0/24"))
        assertTrue(cmd.contains("-sn"))
        assertTrue(cmd.contains("-oN -"))
    }

    @Test(expected = IllegalArgumentException::class)
    fun crtshRejectsInputWithoutDomain() {
        kotlinx.coroutines.runBlocking { TargetDiscovery.crtshHosts("localhost") }
    }
}
