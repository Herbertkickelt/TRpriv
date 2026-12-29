package de.trpriv.app.data

import android.app.Application
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.ConscryptMode
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

/** Backup/Restore (Phase 0.4): Roundtrip, Validierung, Merge-Logik und Store-Anbindung. */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [34])
@ConscryptMode(ConscryptMode.Mode.OFF)
class CampaignBackupTest {

    private fun campaign(id: String, name: String = "Kampagne $id", findings: Int = 0): Campaign =
        Campaign(
            id = id,
            name = name,
            client = "Kunde-$id",
            authorization = Authorization(authorizedBy = "Auditor", authorizationRef = "REF-$id"),
            targets = listOf(Target(id = "t-$id", host = "10.0.0.1", ports = "22,80")),
            results = listOf(ScanResult(targetId = "t-$id", host = "10.0.0.1", timestamp = 123L)),
            findings = (1..findings).map { f ->
                Finding(
                    id = "f-$id-$f", target = "10.0.0.1", title = "Finding $f",
                    severity = Severity.HIGH, evidence = "proof-$f"
                )
            },
            createdAt = 42L,
            status = CampaignStatus.ACTIVE.name
        )

    // ---- Pure Funktionen: Roundtrip, Merge, Validierung ------------------------

    @Test
    fun `encode-decode-Roundtrip erhält Kampagnen vollständig`() {
        val original = listOf(campaign("a", findings = 2), campaign("b"))
        val text = CampaignStore.encodeBackup(original)
        assertEquals(original, CampaignStore.decodeBackup(text))
    }

    @Test
    fun `merge ersetzt per ID und ergänzt Neue`() {
        val a = campaign("a")
        val b = campaign("b")
        val bNeu = campaign("b", name = "Kampagne b (neu)")
        val c = campaign("c")
        val merged = CampaignStore.mergeCampaigns(listOf(a, b), listOf(bNeu, c))
        // Neue zuerst, Ersetzte an Bestandsposition, nicht Importierte bleiben unverändert:
        assertEquals(listOf(c, bNeu, a), merged)
    }

    @Test
    fun `merge ohne Treffer lässt Bestand unangetastet`() {
        val existing = listOf(campaign("a"), campaign("b"))
        val merged = CampaignStore.mergeCampaigns(existing, listOf(campaign("c")))
        assertEquals(listOf(campaign("c")) + existing, merged)
    }

    @Test
    fun `decodeBackup lehnt ungültiges Format ab`() {
        val ex = assertThrows(IllegalArgumentException::class.java) {
            CampaignStore.decodeBackup("kein json")
        }
        assertTrue(ex.message!!.contains("Format"))
    }

    @Test
    fun `decodeBackup lehnt leere Backups ab`() {
        val ex = assertThrows(IllegalArgumentException::class.java) {
            CampaignStore.decodeBackup("[]")
        }
        assertTrue(ex.message!!.contains("keine Kampagnen"))
    }

    @Test
    fun `decodeBackup lehnt Einträge ohne id oder ohne name ab`() {
        val ohneId = CampaignStore.encodeBackup(listOf(Campaign(id = "", name = "X")))
        val ex = assertThrows(IllegalArgumentException::class.java) { CampaignStore.decodeBackup(ohneId) }
        assertTrue(ex.message!!.contains("id/name"))

        val ohneName = CampaignStore.encodeBackup(listOf(Campaign(id = "x", name = "")))
        assertThrows(IllegalArgumentException::class.java) { CampaignStore.decodeBackup(ohneName) }
    }

    // ---- Store-Anbindung: SAF-Roundtrip, Persistenz, Größen-Cap ----------------

    @Test
    fun `export und import laufen als vollständigen Roundtrip`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Application>()
        val store = CampaignStore(context)
        store.save(campaign("a", findings = 1))
        store.save(campaign("b"))

        val uri = Uri.parse("content://trpriv.test/backup.json")
        val sink = ByteArrayOutputStream()
        shadowOf(context.contentResolver).registerOutputStream(uri, sink)
        assertEquals(2, store.exportBackup(uri))

        // Frischer Store auf derselben Persistenzdatei (simulierter Gerätewechsel).
        val importer = CampaignStore(context)
        importer.load()
        assertEquals(listOf(campaign("b"), campaign("a", findings = 1)), importer.campaigns.value)

        // Backup mit aktualisiertem a + neuer Kampagne c einspielen.
        val backup = CampaignStore.encodeBackup(
            listOf(campaign("a", name = "Kampagne a (neu)"), campaign("c"))
        )
        shadowOf(context.contentResolver).registerInputStream(uri, ByteArrayInputStream(backup.toByteArray()))
        val result = importer.importBackup(uri)

        assertEquals(BackupImportResult(imported = 2, updated = 1), result)
        assertEquals("2 Kampagnen importiert (1 aktualisiert)", result.toString())
        // Merge-Ordnung: c (neu) vorne, a ersetzt, b bleibt – und alles persistiert.
        assertEquals(
            listOf(campaign("c"), campaign("a", name = "Kampagne a (neu)"), campaign("b")),
            importer.campaigns.value
        )
        val reloaded = CampaignStore(context)
        reloaded.load()
        assertEquals(importer.campaigns.value, reloaded.campaigns.value)
    }

    @Test
    fun `import lehnt Dateien über 5 MB ab`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Application>()
        val store = CampaignStore(context)
        store.load()

        val uri = Uri.parse("content://trpriv.test/too-big.json")
        val big = ByteArray(CampaignStore.MAX_IMPORT_BYTES + 1)
        shadowOf(context.contentResolver).registerInputStream(uri, ByteArrayInputStream(big))

        val ex = try {
            store.importBackup(uri); null
        } catch (e: IllegalArgumentException) {
            e
        }
        assertNotNull("Übergroßes Backup muss abgelehnt werden", ex)
        assertTrue(ex!!.message!!.contains("5 MB"))
    }
}
